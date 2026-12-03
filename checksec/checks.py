"""Contrôles hors CVE : correctifs non actifs, intégrité, comptes, SSH, indicateurs, couverture."""
from __future__ import annotations

import re
import time
from typing import Dict, List

from .collection import Collection
from .findings import Finding
from .inventory import OSInfo, Package

DOC_PATHS = ("/usr/share/doc/", "/usr/share/man/", "/usr/share/info/", "/usr/share/locale/",
             "/usr/share/lintian/", "/usr/share/help/")
# Fichiers de paquet dont l'absence est normale (caches vidés, en particulier dans les images Docker)
BENIGN_MISSING = ("/var/lib/apt/lists/", "/var/cache/apt/", "/var/cache/debconf/", "/var/log/")
TMP_PATHS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")
CRITICAL_BIN_PREFIXES = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/lib", "/usr/lib", "/usr/libexec/")


def _vkey(v: str):
    """Tri « naturel » proche de sort -V."""
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", v)]


# ----------------------------------------------------------------- noyau --
def kernel_status(col: Collection) -> Dict:
    running = col.kv("kernel").get("running", "")
    installed = [l.strip() for l in col.lines("kernels_installed") if l.strip()]
    newest = max(installed, key=_vkey) if installed else ""
    return {"running": running, "installed": installed, "newest": newest,
            "outdated": bool(newest) and running != newest and _vkey(running) < _vkey(newest)}


def check_kernel(col: Collection) -> List[Finding]:
    ks = kernel_status(col)
    out: List[Finding] = []
    rr = col.kv("reboot_required")
    if ks["outdated"]:
        out.append(Finding(
            key="patch:kernel-not-running", category="patch", severity="high",
            title="Le noyau actif n'est pas le plus récent installé",
            detail=(f"Noyau actif : {ks['running']} ; plus récent installé : {ks['newest']}. "
                    "Les correctifs du noyau sont installés mais PAS actifs tant que le serveur n'a pas "
                    "redémarré. Les CVE noyau évaluées sur le paquet installé sont donc optimistes."),
            evidence=[f"uname -r = {ks['running']}"] + [f"/boot : vmlinuz-{k}" for k in ks["installed"]],
            recommendation="Planifier un redémarrage (ou un live-patch : kpatch / Canonical Livepatch).",
            attack=["T1068"]))
    elif not ks["installed"]:
        out.append(Finding(
            key="coverage:kernel", category="coverage", severity="info",
            title="Noyaux installés non vérifiables",
            detail="Aucun noyau trouvé dans /boot (conteneur, /boot non monté ou non lisible). "
                   "Impossible de vérifier que le noyau actif est à jour."))
    if rr.get("flag") == "1" or rr.get("needs_restarting_rc") == "1":
        pkgs = [l.split("=", 1)[1] for l in col.lines("reboot_required") if l.startswith("pkg=")]
        out.append(Finding(
            key="patch:reboot-required", category="patch", severity="medium",
            title="Le système signale qu'un redémarrage est nécessaire",
            evidence=pkgs[:20] or ["/var/run/reboot-required présent"],
            recommendation="Planifier un redémarrage dans une fenêtre de maintenance."))
    return out


# ---------------------------------------- processus sur binaires remplacés --
def check_stale_processes(col: Collection) -> List[Finding]:
    out: List[Finding] = []
    stale: Dict[str, Dict] = {}
    for line in col.lines("stale_processes"):
        f = line.split("\t")
        if len(f) < 4:
            continue
        pid, comm, exe, path = f[:4]
        exe_clean = exe.replace(" (deleted)", "")
        if exe.startswith("/memfd:") or path.startswith("/memfd:"):
            out.append(Finding(
                key=f"compromise:memfd:{comm}:{exe_clean}", category="compromise", severity="high",
                title=f"Processus exécuté depuis la mémoire (memfd) : {comm}",
                detail="Le binaire du processus n'existe pas sur le disque (memfd_create). Technique d'exécution "
                       "« sans fichier » utilisée par des maliciels pour échapper aux antivirus ; aussi utilisée "
                       "par quelques logiciels légitimes (sandbox, JIT). À expliquer.",
                evidence=[f"pid={pid} comm={comm} exe={exe}"],
                recommendation="Identifier le parent (ps -o ppid= -p PID), la ligne de commande et l'éditeur. "
                               "Si légitime, l'accepter dans exceptions.json avec justification.",
                attack=["T1620"]))
            continue
        if path.startswith(TMP_PATHS):
            out.append(Finding(
                key=f"compromise:tmp-lib:{comm}:{path}", category="compromise", severity="high",
                title=f"Bibliothèque chargée depuis un répertoire temporaire puis supprimée : {comm}",
                detail="Un processus a chargé du code depuis /tmp, /dev/shm ou /var/tmp, et le fichier a été "
                       "effacé. Comportement typique d'un implant.",
                evidence=[f"pid={pid} comm={comm} exe={exe_clean} fichier={path}"],
                recommendation="Investigation : capture mémoire du processus (avant tout redémarrage), "
                               "analyse de /proc/PID/maps, connexions réseau.",
                attack=["T1574.006", "T1620"]))
            continue
        s = stale.setdefault(exe_clean, {"comm": comm, "pids": set(), "files": set()})
        s["pids"].add(pid)
        s["files"].add(path)
    for exe, s in sorted(stale.items()):
        out.append(Finding(
            key=f"patch:stale-process:{exe}", category="patch", severity="medium",
            title=f"Processus utilisant une version supprimée (non corrigée) : {s['comm']}",
            detail="Le binaire ou des bibliothèques ont été mis à jour sur disque, mais le processus tourne "
                   "toujours avec l'ancienne version en mémoire : le correctif n'est PAS actif.",
            evidence=[f"binaire : {exe}", f"pids : {', '.join(sorted(s['pids'], key=int)[:10])}"]
                     + [f"chargé : {p}" for p in sorted(s["files"])[:10]],
            recommendation="Redémarrer le service concerné (systemctl restart …) — ou needrestart -r l.",
            extra={"exe": exe, "files": sorted(s["files"])}))
    return out


# ------------------------------------------- intégrité vs empreintes éditeur --
_VERIFY_RE = re.compile(r"^(?P<flags>\S+)\s+(?:(?P<attr>[cdglr])\s+)?(?P<path>/.*)$")


def check_integrity(col: Collection) -> List[Finding]:
    lines = col.lines("integrity")
    tool = next((l.split("=", 1)[1] for l in lines if l.startswith("tool=")), "")
    if not tool or tool == "skipped":
        return [Finding(key="coverage:integrity", category="coverage", severity="info",
                        title="Vérification d'intégrité des paquets non effectuée",
                        detail="dpkg --verify / rpm -Va non exécuté (désactivé ou outil absent) : "
                               "on ne peut pas affirmer que les binaires sont ceux de l'éditeur.")]
    modified_bin, modified_other, conf, missing_doc, missing = [], [], [], [], []
    for l in lines:
        m = _VERIFY_RE.match(l)
        if not m:
            continue
        flags, attr, path = m.group("flags"), m.group("attr"), m.group("path")
        if flags == "missing":
            (missing_doc if path.startswith(DOC_PATHS + BENIGN_MISSING) else missing).append(path)
        elif attr == "c":
            conf.append(f"{flags} {path}")
        elif "5" in flags or "S" in flags or "M" in flags or "U" in flags or "G" in flags:
            if path.startswith(DOC_PATHS):
                modified_other.append(f"{flags} {path}")
            elif path.startswith(CRITICAL_BIN_PREFIXES):
                modified_bin.append(f"{flags} {path}")
            else:
                modified_other.append(f"{flags} {path}")
    out: List[Finding] = []
    if modified_bin:
        out.append(Finding(
            key="compromise:integrity-binaries", category="compromise", severity="critical",
            title=f"{len(modified_bin)} binaire(s)/bibliothèque(s) différent(s) de la version de l'éditeur",
            detail=f"{tool} compare chaque fichier à l'empreinte fournie par le paquet signé de l'éditeur. "
                   "Un binaire système modifié hors gestionnaire de paquets est un indicateur fort de "
                   "compromission (rootkit, porte dérobée) — ou d'une modification manuelle non tracée.",
            evidence=modified_bin[:30],
            recommendation="NE PAS redémarrer ni « réparer » avant investigation : préserver les preuves, "
                           "comparer le fichier avec celui du paquet (apt download / dnf download), "
                           "isoler le serveur si non expliqué.",
            attack=["T1554", "T1036.005"]))
    if modified_other:
        out.append(Finding(
            key="drift:integrity-other", category="drift", severity="medium",
            title=f"{len(modified_other)} fichier(s) de paquet modifié(s) (hors binaires)",
            evidence=modified_other[:30],
            recommendation="Vérifier l'origine de ces modifications."))
    if missing:
        out.append(Finding(
            key="drift:integrity-missing", category="drift", severity="medium",
            title=f"{len(missing)} fichier(s) de paquet manquant(s)",
            evidence=missing[:30],
            recommendation="Un binaire supprimé peut masquer une manipulation ; vérifier."))
    if conf:
        out.append(Finding(
            key="info:conffiles-modified", category="coverage", severity="info",
            title=f"{len(conf)} fichier(s) de configuration personnalisé(s)",
            detail="Normal sur un serveur configuré ; suivis par la référence (file_hashes) plutôt que "
                   "par l'empreinte éditeur.",
            evidence=conf[:15]))
    if missing_doc:
        out.append(Finding(
            key="info:missing-doc", category="coverage", severity="info",
            title=f"{len(missing_doc)} fichier(s) de documentation ou de cache absent(s) (ignoré)",
            detail="Typique des images minimales et des conteneurs (documentation exclue, caches APT vidés) ; "
                   "sans impact sécurité."))
    return out


# ------------------------------------------------------------- comptes --
def check_accounts(col: Collection) -> List[Finding]:
    out: List[Finding] = []
    for l in col.lines("passwd"):
        f = l.split(":")
        if len(f) >= 7 and f[2] == "0" and f[0] != "root":
            out.append(Finding(
                key=f"compromise:uid0:{f[0]}", category="compromise", severity="critical",
                title=f"Compte « {f[0]} » avec UID 0 (équivalent root)",
                detail="Un second compte root est une technique classique de persistance.",
                evidence=[l], recommendation="Vérifier l'origine du compte ; le désactiver si non justifié.",
                attack=["T1136.001", "T1078.003"]))
    passwd_shells = {l.split(":")[0]: l.split(":")[6] for l in col.lines("passwd") if len(l.split(":")) >= 7}
    for l in col.lines("account_status"):
        f = l.split("\t")
        if len(f) == 2 and f[1] == "empty":
            shell = passwd_shells.get(f[0], "")
            sev = "low" if shell.endswith(("nologin", "false")) else "critical"
            out.append(Finding(
                key=f"hardening:empty-password:{f[0]}", category="hardening", severity=sev,
                title=f"Compte « {f[0]} » sans mot de passe",
                evidence=[f"shell : {shell or '?'}"],
                recommendation=f"Verrouiller : passwd -l {f[0]}",
                attack=["T1078.003"]))
    return out


# ------------------------------------------------ processus à l'écoute --
def check_listeners(col: Collection) -> List[Finding]:
    """Un service réseau qui n'appartient à aucun paquet est suspect, même sans référence."""
    out: List[Finding] = []
    seen = set()
    for l in col.lines("listening_procs"):
        f = l.split("\t")
        if len(f) < 3 or f[2] or not f[1]:
            continue
        exe = f[1].replace(" (deleted)", "")
        if exe in seen:
            continue
        seen.add(exe)
        ports = [m for line in col.lines("listening") if f"pid={f[0]}," in line
                 for m in [line.split()[4] if len(line.split()) > 4 else "?"]]
        hidden = "/." in exe
        if exe.startswith(TMP_PATHS) or hidden:
            out.append(Finding(
                key=f"compromise:listener:{exe}", category="compromise", severity="critical",
                title=f"Service réseau lancé depuis un emplacement suspect : {exe}",
                detail="Un processus à l'écoute sur le réseau s'exécute depuis un répertoire temporaire ou "
                       "caché et n'appartient à aucun paquet : profil typique d'une porte dérobée.",
                evidence=[f"pid={f[0]} exe={f[1]}"] + [f"écoute : {p}" for p in ports],
                recommendation="Isoler le serveur, capturer la mémoire du processus, identifier le vecteur "
                               "d'entrée avant tout nettoyage.",
                attack=["T1571", "T1036.005"]))
        elif not exe.startswith(("/usr/local/", "/opt/")):
            out.append(Finding(
                key=f"drift:listener-unpackaged:{exe}", category="drift", severity="high",
                title=f"Service réseau hors gestionnaire de paquets : {exe}",
                evidence=[f"pid={f[0]} exe={f[1]}"] + [f"écoute : {p}" for p in ports],
                recommendation="Identifier l'origine du binaire.", attack=["T1571"]))
    return out


# ----------------------------------------------------------------- SSH --
def check_sshd(col: Collection) -> List[Finding]:
    cfg: Dict[str, str] = {}
    for l in col.lines("sshd_effective"):
        p = l.split(None, 1)
        if len(p) == 2:
            cfg.setdefault(p[0].lower(), p[1].strip().lower())
    if not cfg:
        return []
    rules = [
        ("permitemptypasswords", "yes", "high", "Connexion SSH autorisée avec mot de passe vide", "PermitEmptyPasswords no"),
        ("permitrootlogin", "yes", "medium", "Connexion SSH directe en root autorisée (mot de passe inclus)", "PermitRootLogin no (ou prohibit-password)"),
        ("passwordauthentication", "yes", "low", "Authentification SSH par mot de passe active", "PasswordAuthentication no (clés uniquement)"),
        ("x11forwarding", "yes", "low", "Redirection X11 active", "X11Forwarding no"),
    ]
    out = []
    for k, bad, sev, title, fix in rules:
        if cfg.get(k) == bad:
            out.append(Finding(key=f"hardening:sshd:{k}", category="hardening", severity=sev, title=title,
                               evidence=[f"sshd -T : {k} {cfg[k]}"], recommendation=fix))
    return out


# --------------------------------------------------------- indicateurs --
def check_preload(col: Collection) -> List[Finding]:
    lines = [l for l in col.lines("ld_preload") if l.strip() and not l.strip().startswith("#")]
    if not lines:
        return []
    return [Finding(
        key="compromise:ld-preload", category="compromise", severity="high",
        title="/etc/ld.so.preload est utilisé",
        detail="Chaque programme du système charge ces bibliothèques : mécanisme favori des rootkits en "
               "espace utilisateur (masquage de fichiers, processus, connexions).",
        evidence=lines[:10],
        recommendation="Vérifier chaque bibliothèque listée (paquet propriétaire, signature).",
        attack=["T1574.006"])]


# ---------------------------------------------------------- couverture --
def check_coverage(col: Collection, os: OSInfo, pkgs: List[Package], now: float) -> List[Finding]:
    out: List[Finding] = []
    if not col.complete:
        out.append(Finding(key="coverage:truncated", category="coverage", severity="high",
                           title="Collecte incomplète (interrompue)",
                           detail="Le marqueur de fin est absent : délai dépassé ou connexion coupée. "
                                  "Les conclusions ne portent que sur les sections reçues."))
    if not col.is_root:
        out.append(Finding(key="coverage:not-root", category="coverage", severity="medium",
                           title="Collecte sans privilèges root",
                           detail="Processus des autres utilisateurs, clés SSH, sudoers, crontabs, "
                                  "configuration sshd et intégrité partiellement invisibles."))
    if not pkgs:
        out.append(Finding(key="coverage:no-packages", category="coverage", severity="high",
                           title="Aucun paquet inventorié", detail="Gestionnaire de paquets non pris en charge."))
    su = col.kv("security_updates")
    ts = int(su.get("apt_lists_mtime", "0") or 0)
    if "apt_lists_mtime" in su:
        age = (now - ts) / 86400 if ts else None
        if age is None or age > 7:
            out.append(Finding(
                key="coverage:apt-lists-stale", category="coverage", severity="low",
                title="Index APT du serveur anciens ou absents",
                detail=("Les « mises à jour disponibles » vues par le serveur ne sont pas fiables : "
                        + (f"index vieux de {age:.0f} jours." if age else "aucun index trouvé.")
                        + " La corrélation OSV (côté bastion) reste à jour.")))
    unmanaged = [l for l in col.lines("unmanaged_software") if l.strip()]
    if unmanaged:
        out.append(Finding(
            key="coverage:unmanaged", category="coverage", severity="low",
            title=f"{len(unmanaged)} logiciel(s) hors gestionnaire de paquets",
            detail="Binaires dans /usr/local, /opt et archives Java : leurs CVE ne sont PAS couvertes par "
                   "l'inventaire des paquets.",
            evidence=unmanaged[:25],
            recommendation="Les inventorier (SBOM avec Syft) ou les remplacer par des paquets maintenus."))
    containers = [l for l in col.lines("containers") if l.strip()]
    if containers:
        out.append(Finding(
            key="coverage:containers", category="coverage", severity="low",
            title=f"{len(containers)} conteneur(s) en cours d'exécution non analysé(s)",
            detail="Les images de conteneurs embarquent leurs propres paquets, non couverts ici.",
            evidence=containers[:20],
            recommendation="Scanner les images (Trivy / Grype) dans la chaîne CI ou depuis le registre."))
    return out


def run_all(col: Collection, os: OSInfo, pkgs: List[Package], now: float = None) -> List[Finding]:
    now = now or time.time()
    out: List[Finding] = []
    for fn in (check_kernel, check_stale_processes, check_listeners, check_integrity, check_accounts,
               check_sshd, check_preload):
        out.extend(fn(col))
    out.extend(check_coverage(col, os, pkgs, now))
    return out
