"""Analyse interne (offres Complet et Continu) : collecte check_sec en lecture seule, analyse, alertes.

Trois sources pour une même collecte (collector/audit-collect.sh) :
- ssh    : la plateforme se connecte en SSH (clé dédiée, commande forcée ou script envoyé par stdin) ;
- script : le client lance le collecteur et dépose le fichier produit ;
- agent  : le service systemd du client envoie la collecte toutes les heures en HTTPS.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select

from .config import Settings, get_settings
from .db import session_scope
from .db.models import AnalyseInterne, Client, Serveur
from .journal import Journal
from .models import Finding, Severity, Status
from .scanner import new_scan_id

METHODES = ("ssh", "script", "agent")
MAX_COLLECTE = 30 * 1024 * 1024
SSH_TIMEOUT = 1200
SEV = {"critical": Severity.critique, "high": Severity.haute, "medium": Severity.moyenne,
       "low": Severity.basse, "info": Severity.info}
RANK = ["critical", "high", "medium", "low", "info"]


class AnalyseRefused(Exception):
    pass


# ------------------------------------------------------------------ fichiers --

def collector_path() -> Path:
    env = os.environ.get("VS_COLLECTEUR", "").strip()
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[3] / "collector" / "audit-collect.sh"


def collector_script() -> bytes:
    return collector_path().read_bytes()


def analysis_dir(settings: Settings, analyse_id: str) -> Path:
    return settings.data_dir / "interne" / analyse_id


def reference_path(settings: Settings, serveur_id: int) -> Path:
    return settings.data_dir / "interne" / "references" / f"serveur-{serveur_id}.json"


def _private_write(path: Path, data: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data.encode("utf-8") if isinstance(data, str) else data)


# ------------------------------------------------------------------------ SSH --

def ssh_dir(settings: Settings) -> Path:
    return settings.data_dir / "ssh"


def ensure_ssh_key(settings: Settings) -> str:
    """Clé ed25519 propre à la plateforme (créée une fois). Renvoie la clé publique."""
    d = ssh_dir(settings)
    key = d / "id_ed25519"
    if not key.exists():
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vigisurface-analyse-interne",
                        "-f", str(key)], check=True, timeout=30)
    return (d / "id_ed25519.pub").read_text(encoding="utf-8").strip()


def public_key(settings: Settings) -> str | None:
    pub = ssh_dir(settings) / "id_ed25519.pub"
    return pub.read_text(encoding="utf-8").strip() if pub.exists() else None


def ssh_command(settings: Settings, serveur: Serveur) -> list[str]:
    d = ssh_dir(settings)
    cmd = ["ssh", "-i", str(d / "id_ed25519"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={d / 'known_hosts'}",
           "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30", "-o", "LogLevel=ERROR",
           "-p", str(serveur.port), f"{serveur.utilisateur}@{serveur.hote}"]
    return cmd + (["audit-collect"] if serveur.mode_ssh == "forced" else ["bash -s"])


def ssh_collect(settings: Settings, serveur: Serveur) -> str:
    ensure_ssh_key(settings)
    cmd = ssh_command(settings, serveur)
    stdin = collector_script() if serveur.mode_ssh != "forced" else b""
    proc = subprocess.run(cmd, input=stdin, capture_output=True, timeout=SSH_TIMEOUT, check=False)
    out = proc.stdout.decode("utf-8", "replace")
    if "@@@SECTION meta" not in out:
        err = proc.stderr.decode("utf-8", "replace").strip()[:300]
        raise RuntimeError(f"collecte SSH échouée (code {proc.returncode}) : {err or 'aucune sortie'}")
    return out


def check_authorization(settings: Settings, serveur: Serveur, test_bypass: bool) -> str:
    """L'analyse SSH part de la plateforme : l'hôte doit figurer dans une autorisation signée du client."""
    from .authz import AuthorizationError, DbAuthorizationStore, normalize_host

    if test_bypass and settings.test_mode:
        return "MODE-TEST"
    try:
        return DbAuthorizationStore(settings, serveur.client_id).find_for_target(normalize_host(serveur.hote)).reference
    except AuthorizationError as exc:
        raise AnalyseRefused(str(exc)) from exc


# ------------------------------------------------------------------- analyses --

def new_row(serveur: Serveur, source: str, operateur: str) -> AnalyseInterne:
    return AnalyseInterne(id=new_scan_id(), serveur_id=serveur.id, client_id=serveur.client_id, source=source,
                          operateur=operateur[:80], statut="en_attente", message="En file d'attente")


def validate_collection(raw: str) -> None:
    if len(raw.encode("utf-8", "replace")) > MAX_COLLECTE:
        raise ValueError("collecte trop volumineuse (30 Mo max)")
    if "@@@SECTION meta" not in raw or "@@@SECTION packages" not in raw:
        raise ValueError("fichier non reconnu : ce n'est pas une collecte audit-collect.sh")


def submit_collection(settings: Settings, serveur_id: int, raw: str, source: str, operateur: str) -> str:
    """Enregistre une collecte (script déposé ou agent) et met son analyse en file."""
    from .taches import QUEUE_INTERNE, enqueue

    validate_collection(raw)
    with session_scope(settings) as s:
        serveur = s.get(Serveur, serveur_id)
        row = new_row(serveur, source, operateur)
        s.add(row)
        analyse_id = row.id
    _private_write(analysis_dir(settings, analyse_id) / "collecte.txt", raw)
    Journal(settings.journal_file).write("collecte_recue", analyse=analyse_id, serveur=serveur_id, source=source,
                                         operateur=operateur, sha256=hashlib.sha256(raw.encode()).hexdigest())
    enqueue(settings, execute_internal, analyse_id, job_id=f"interne-{analyse_id}", queue=QUEUE_INTERNE)
    return analyse_id


def start_ssh(settings: Settings, serveur_id: int, operateur: str, origine: str = "manuel") -> str:
    from .taches import QUEUE_INTERNE, enqueue

    with session_scope(settings) as s:
        row = new_row(s.get(Serveur, serveur_id), "ssh", operateur)
        row.message = "En file d'attente" if origine == "manuel" else "Analyse mensuelle"
        s.add(row)
        analyse_id = row.id
    enqueue(settings, execute_internal, analyse_id, job_id=f"interne-{analyse_id}", queue=QUEUE_INTERNE)
    return analyse_id


def _set(settings: Settings, analyse_id: str, **fields) -> None:
    with session_scope(settings) as s:
        row = s.get(AnalyseInterne, analyse_id)
        for k, v in fields.items():
            setattr(row, k, v)


def execute_internal(analyse_id: str) -> str:
    settings = get_settings()
    journal = Journal(settings.journal_file)
    with session_scope(settings) as s:
        row = s.get(AnalyseInterne, analyse_id)
        if row is None or row.statut != "en_attente":
            return "ignoré"
        row.statut, row.message = "en_cours", "Collecte"
        serveur = row.serveur
        source, test_bypass = row.source, row.operateur.startswith(("web:", "cli"))
        s.expunge(serveur)
    try:
        if source == "ssh":
            ref = check_authorization(settings, serveur, test_bypass)
            journal.write("analyse_interne_debut", analyse=analyse_id, serveur=serveur.nom, hote=serveur.hote,
                          autorisation=ref, ip_source=settings.source_ip)
            raw = ssh_collect(settings, serveur)
            _private_write(analysis_dir(settings, analyse_id) / "collecte.txt", raw)
        else:
            raw = (analysis_dir(settings, analyse_id) / "collecte.txt").read_text(encoding="utf-8", errors="replace")
        with session_scope(settings) as s:
            if s.get(AnalyseInterne, analyse_id).statut == "annulé":
                return "annulé"
        _set(settings, analyse_id, message="Correspondance des failles (OSV, KEV, EPSS)")
        analyze(settings, analyse_id, serveur, raw)
    except AnalyseRefused as exc:
        journal.write("analyse_interne_refusee", analyse=analyse_id, serveur=serveur.nom, motif=str(exc))
        _set(settings, analyse_id, statut="refusé", message=str(exc)[:400], fin=datetime.now(timezone.utc))
        return "refusé"
    except Exception as exc:  # noqa: BLE001
        journal.write("analyse_interne_erreur", analyse=analyse_id, serveur=serveur.nom, erreur=str(exc)[:300])
        _set(settings, analyse_id, statut="erreur", message=str(exc)[:400], fin=datetime.now(timezone.utc))
        return "erreur"
    try:
        from .alertes import process_internal

        process_internal(settings, analyse_id)
    except Exception as exc:  # noqa: BLE001
        journal.write("alerte_erreur", analyse=analyse_id, erreur=str(exc)[:300])
    return "terminé"


def analyze(settings: Settings, analyse_id: str, serveur: Serveur, raw: str) -> dict:
    from checksec import engine, report
    from checksec.collection import parse
    from checksec.feeds import Feeds

    col = parse(raw)
    feeds = Feeds(str(settings.cache_dir / "checksec"), offline=not settings.online)
    ref = reference_path(settings, serveur.id)
    result = engine.run(col, feeds, baseline_path=str(ref) if ref.exists() else None)
    d = analysis_dir(settings, analyse_id)
    _private_write(d / "rapport-technique.html", report.render_html(result))
    stored = {k: v for k, v in result.items() if not k.startswith("_")}
    c = result["counts"]
    _set(settings, analyse_id, statut="terminé", message=result["verdict_label"], verdict=result["verdict"],
         verdict_label=result["verdict_label"], hote_declare=result["host"][:253], vuln=c["vuln"], kev=c["kev"],
         p1=c["vuln_by_priority"]["P1"], compromission=c["compromise"], correctifs=c["patch"],
         collecte_sha256=col.sha256, resultat=stored, fin=datetime.now(timezone.utc))
    Journal(settings.journal_file).write("analyse_interne_fin", analyse=analyse_id, serveur=serveur.nom,
                                         verdict=result["verdict"], cve=c["vuln"], kev=c["kev"],
                                         compromission=c["compromise"], sha256=col.sha256)
    return result


def save_reference(settings: Settings, analyse_id: str, force: bool = False) -> list[str]:
    """Valide l'état d'une analyse comme référence (détection des écarts). Refusé en cas de compromission."""
    from checksec import baseline as bl
    from checksec import engine
    from checksec.collection import parse
    from checksec.inventory import parse_packages

    with session_scope(settings) as s:
        row = s.get(AnalyseInterne, analyse_id)
        if row is None or row.statut != "terminé":
            raise ValueError("analyse introuvable ou non terminée")
        serveur_id = row.serveur_id
        blockers = engine.blocking_for_baseline(row.resultat)
    if blockers and not force:
        return blockers
    col = parse((analysis_dir(settings, analyse_id) / "collecte.txt").read_text(encoding="utf-8", errors="replace"))
    path = reference_path(settings, serveur_id)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    bl.save(str(path), col, bl.snapshot(col, parse_packages(col)), note=f"analyse {analyse_id}")
    with session_scope(settings) as s:
        s.get(Serveur, serveur_id).reference_le = datetime.now(timezone.utc)
    Journal(settings.journal_file).write("reference_validee", analyse=analyse_id, serveur=serveur_id)
    return []


# --------------------------------------------------- fusion dans le rapport --

def _worst(sevs: list[str]) -> str:
    return min(sevs, key=RANK.index)


def to_findings(serveur_nom: str, result: dict) -> list[Finding]:
    """Constats check_sec → constats VigiSurface (catégorie « Serveurs »), CVE regroupées par paquet."""
    out: list[Finding] = []
    by_pkg: dict[str, list[dict]] = {}
    for f in result.get("findings", []):
        if f.get("accepted"):
            continue
        cat = f["category"]
        if cat == "vuln":
            by_pkg.setdefault(f["extra"].get("package", "?"), []).append(f)
        elif cat == "compromise":
            out.append(Finding(category="Serveurs", severity=Severity.critique, asset=serveur_nom,
                               title=f"{serveur_nom} : {f['title']}", detail=f.get("detail", ""),
                               recommendation=f.get("recommendation") or "Investiguer avant toute autre action."))
        elif cat in ("drift", "patch", "hardening") and f["severity"] in ("critical", "high", "medium"):
            out.append(Finding(category="Serveurs", severity=SEV[f["severity"]], asset=serveur_nom,
                               title=f"{serveur_nom} : {f['title']}", detail=f.get("detail", ""),
                               recommendation=f.get("recommendation", "")))
    for pkg, items in sorted(by_pkg.items()):
        cves = sorted({i["extra"].get("cve", "") for i in items if i["extra"].get("cve")})
        epss = max((i["extra"].get("epss") or 0.0 for i in items), default=0.0)
        fixed = next((i["extra"].get("fixed") for i in items if i["extra"].get("fixed")), None)
        out.append(Finding(
            category="Serveurs", severity=SEV[_worst([i["severity"] for i in items])], asset=serveur_nom,
            status=Status.vulnerable, cves=cves, kev=any(i["extra"].get("kev") for i in items), epss=epss or None,
            title=f"{serveur_nom} : {pkg}, {len(cves)} faille(s) (version installée {items[0]['extra'].get('version', '?')})",
            detail="Version du paquet confirmée vulnérable par l'avis de la distribution.",
            recommendation=f"Mettre à jour {pkg}" + (f" (version corrigée {fixed} ou plus)." if fixed else ".")))
    return out


def latest_for_client(settings: Settings, client_id: int, max_age_days: int = 35) -> list[tuple[str, dict]]:
    """Dernière analyse terminée de chaque serveur du client, si elle a moins de max_age_days."""
    limit = datetime.now(timezone.utc) - timedelta(days=max_age_days)
    with session_scope(settings) as s:
        out = []
        for srv in s.scalars(select(Serveur).where(Serveur.client_id == client_id).order_by(Serveur.nom)):
            row = s.scalars(select(AnalyseInterne).where(AnalyseInterne.serveur_id == srv.id,
                                                         AnalyseInterne.statut == "terminé",
                                                         AnalyseInterne.cree_le >= limit)
                            .order_by(AnalyseInterne.cree_le.desc()).limit(1)).first()
            if row is not None and row.resultat:
                out.append((srv.nom, row.resultat))
        return out


def internal_findings(settings: Settings, client_id: int | None) -> tuple[list[Finding], list[str]]:
    if not client_id:
        return [], []
    with session_scope(settings) as s:
        client = s.get(Client, client_id)
        if client is None or client.offre_effective not in ("complet", "continu"):
            return [], []
    findings: list[Finding] = []
    names: list[str] = []
    for nom, result in latest_for_client(settings, client_id):
        findings += to_findings(nom, result)
        names.append(f"{nom} : {result.get('verdict_label', '?')}")
    return findings, names


# ------------------------------------------------------------------ agent --

def new_agent_token(settings: Settings, serveur_id: int) -> str:
    token = "vsa_" + secrets.token_urlsafe(32)
    with session_scope(settings) as s:
        srv = s.get(Serveur, serveur_id)
        srv.agent_jeton_hash = hashlib.sha256(token.encode()).hexdigest()
        srv.agent_silence_signale = False
    Journal(settings.journal_file).write("jeton_agent_genere", serveur=serveur_id)
    return token


def server_for_token(s, token: str) -> Serveur | None:
    if not token.startswith("vsa_"):
        return None
    return s.scalar(select(Serveur).where(Serveur.agent_jeton_hash == hashlib.sha256(token.encode()).hexdigest(),
                                          Serveur.methode == "agent"))


def certificate_pin(settings: Settings) -> str | None:
    """Empreinte de clé publique du certificat s'il est auto-signé (curl --pinnedpubkey), sinon None."""
    import base64

    cert = os.environ.get("VS_TLS_CERT", "")
    if not cert or not Path(cert).exists():
        return None
    try:
        names = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"],
                               capture_output=True, text=True, timeout=10, check=True).stdout.splitlines()
        subject = names[0].split("=", 1)[1].strip()
        issuer = names[1].split("=", 1)[1].strip()
        if subject != issuer:
            return None
        pem = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-pubkey"], capture_output=True,
                             timeout=10, check=True).stdout
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pem, capture_output=True,
                             timeout=10, check=True).stdout
    except (OSError, subprocess.SubprocessError, IndexError):
        return None
    return "sha256//" + base64.b64encode(hashlib.sha256(der).digest()).decode()


def silent_agents(settings: Settings, now: datetime | None = None, hours: int = 3) -> list[str]:
    from .alertes import notify_admin
    from .planning import aware

    now = now or datetime.now(timezone.utc)
    with session_scope(settings) as s:
        rows = s.scalars(select(Serveur).where(Serveur.methode == "agent", Serveur.agent_jeton_hash.is_not(None),
                                               Serveur.agent_silence_signale.is_(False))).all()
        silent = []
        for srv in rows:
            last = aware(srv.agent_dernier_contact) or aware(srv.cree_le)
            if last < now - timedelta(hours=hours) and srv.client.abonne:
                silent.append(f"{srv.client.nom} / {srv.nom} (dernier contact : "
                              f"{srv.agent_dernier_contact:%d/%m/%Y %H:%M} UTC)" if srv.agent_dernier_contact
                              else f"{srv.client.nom} / {srv.nom} (jamais connecté)")
                srv.agent_silence_signale = True
    if silent:
        notify_admin(settings, f"{len(silent)} agent(s) silencieux",
                     "Ces agents n'ont rien envoyé depuis plus de 3 heures :\n- " + "\n- ".join(silent))
    return silent


# ---------------------------------------------------------------- rapport PDF --

SEV_CSS = {"critical": "critique", "high": "haute", "medium": "moyenne", "low": "basse", "info": "info"}
PRIOS = ["P1", "P2", "P3", "P4"]


def packages_table(result: dict) -> list[dict]:
    by_pkg: dict[str, dict] = {}
    for f in result.get("findings", []):
        if f["category"] != "vuln" or f.get("accepted"):
            continue
        e = f.get("extra", {})
        p = by_pkg.setdefault(e.get("package", "?"), {"nom": e.get("package", "?"), "version": e.get("version", ""),
                                                      "fixed": None, "prio": "P4", "kev": False, "cves": []})
        p["fixed"] = p["fixed"] or e.get("fixed")
        p["kev"] = p["kev"] or bool(e.get("kev"))
        if e.get("priority") in PRIOS and PRIOS.index(e["priority"]) < PRIOS.index(p["prio"]):
            p["prio"] = e["priority"]
        if e.get("cve") and e["cve"] not in p["cves"]:
            p["cves"].append(e["cve"])
    return sorted(by_pkg.values(), key=lambda p: (PRIOS.index(p["prio"]), not p["kev"], -len(p["cves"]), p["nom"]))


def report_context(row: AnalyseInterne) -> dict:
    res = row.resultat or {}
    findings = [f for f in res.get("findings", []) if not f.get("accepted")]
    urgent = [f for f in findings if f["category"] in ("compromise", "drift") and f["severity"] in ("critical", "high")]
    autres = [f for f in findings if f["category"] not in ("vuln", "coverage") and f not in urgent
              and f["severity"] in ("critical", "high", "medium")]
    return {"res": res, "c": res.get("counts", {}), "urgent": urgent[:8], "autres": autres[:30],
            "paquets": packages_table(res), "sevcss": SEV_CSS, "serveur": row.serveur.nom,
            "client": row.client.nom, "brand": row.client.marque_rapport, "source": row.source,
            "quand": row.fin or row.cree_le}


def write_internal_pdf(settings: Settings, analyse_id: str) -> Path:
    from jinja2 import Environment, PackageLoader, select_autoescape
    from weasyprint import HTML

    path = analysis_dir(settings, analyse_id) / "rapport.pdf"
    if path.exists():
        return path
    with session_scope(settings) as s:
        row = s.get(AnalyseInterne, analyse_id)
        if row is None or row.statut != "terminé":
            raise FileNotFoundError(analyse_id)
        env = Environment(loader=PackageLoader("vigisurface", "templates"), autoescape=select_autoescape(["j2"]))
        html = env.get_template("rapport_interne.html.j2").render(**report_context(row))
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    HTML(string=html).write_pdf(str(path))
    return path
