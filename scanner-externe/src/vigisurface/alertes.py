from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select

from . import mail
from .config import Settings
from .db import session_scope
from .db.models import AnalyseInterne, Alerte, Autorisation, Client, Envoi, Scan
from .journal import Journal
from .models import Finding, ScanResult, Severity, Status
from .report import GRADE_TEXT, SEV_LABEL
from .scanner import scan_dir

ALERT_OFFERS = ("essentiel", "complet", "continu")
INTERNAL_OFFERS = ("complet", "continu")
GRADES = "ABCDEF"


def finding_key(f: Finding) -> str:
    ident = ",".join(sorted(f.cves)) if f.cves else f.title
    return f"{f.category}|{f.asset}|{ident}"[:400]


def is_alertable(f: Finding) -> bool:
    if not f.confirmed:
        return False
    return f.severity == Severity.critique or f.kev or (f.severity == Severity.haute and f.status == Status.vulnerable)


def new_critical(previous: ScanResult | None, current: ScanResult) -> list[Finding]:
    known = {finding_key(f) for f in previous.findings if is_alertable(f)} if previous else set()
    return [f for f in current.sorted_findings() if is_alertable(f) and finding_key(f) not in known]


def grade_drop(previous: ScanResult | None, current: ScanResult) -> bool:
    if previous is None:
        return False
    before, after = GRADES.index(previous.grade), GRADES.index(current.grade)
    return after - before >= 2 or (after >= 3 and after > before)


def espace_url(settings: Settings, client: Client | None) -> str | None:
    return f"{settings.base_url}/espace" if client is not None else None


def recipient(client: Client) -> str:
    return client.partenaire.email if client.partenaire is not None else client.email


def _send(settings: Settings, kind: str, to: str, subject: str, text: str, html: str | None,
          client_id: int | None = None, scan_id: str | None = None,
          attachments: list[tuple[str, bytes, str]] | None = None, b: dict | None = None) -> bool:
    try:
        statut, erreur = mail.send(to, subject, text, html, attachments, settings,
                                   unsubscribe_url=(b or {}).get("desabonnement_url"),
                                   reply_to=(b or {}).get("signature_email")), ""
    except Exception as exc:  # noqa: BLE001
        statut, erreur = "erreur", str(exc)[:400]
    with session_scope(settings) as s:
        s.add(Envoi(type=kind, destinataire=to, sujet=subject[:300], statut=statut, erreur=erreur,
                    client_id=client_id, scan_id=scan_id))
    Journal(settings.journal_file).write("envoi", type=kind, destinataire=to, statut=statut, scan_id=scan_id,
                                         erreur=erreur or None)
    return statut != "erreur"


def _previous(s, row: Scan) -> ScanResult | None:
    q = select(Scan).where(Scan.statut == "terminé", Scan.id != row.id, Scan.cree_le <= row.cree_le)
    q = q.where(Scan.cible_id == row.cible_id) if row.cible_id else q.where(Scan.cible == row.cible,
                                                                           Scan.client_id == row.client_id)
    prev = s.scalars(q.order_by(Scan.cree_le.desc()).limit(1)).first()
    return prev.result_model() if prev else None


def process_scan(settings: Settings, scan_id: str) -> list[int]:
    """Après un scan terminé : alertes critiques (offres payantes) puis envoi du rapport si planifié."""
    with session_scope(settings) as s:
        row = s.get(Scan, scan_id)
        if row is None or row.statut != "terminé" or row.client is None:
            return []
        client = row.client
        result = row.result_model()
        previous = _previous(s, row)
        alerts: list[Alerte] = []
        if client.offre_effective in ALERT_OFFERS and client.abonne and client.alertes:
            for f in new_critical(previous, result):
                alerts.append(Alerte(scan_id=row.id, client_id=client.id, gravite=f.severity.value,
                                     titre=f.title[:300], detail=f.detail, cle=finding_key(f)))
            if grade_drop(previous, result):
                alerts.append(Alerte(scan_id=row.id, client_id=client.id, gravite="note",
                                     titre=f"Note dégradée : {previous.grade} → {result.grade}",
                                     cle=f"note|{previous.grade}|{result.grade}"))
            s.add_all(alerts)
            s.flush()
        b = mail.branding(settings, client, unsubscribe=True)
        ctx = dict(client=client, row=row, r=result, b=b, alerts=alerts, previous=previous,
                   grade_text=GRADE_TEXT[result.grade], SEV_LABEL=SEV_LABEL, espace_url=espace_url(settings, client),
                   priorities=[f for f in result.confirmed_findings() if f.severity != Severity.info][:3],
                   preheader=f"Nouveau point critique sur {result.target}")
        to, client_id = recipient(client), client.id
        send_report = row.origine == "planifié" and client.rapports_email
        alert_ids = [a.id for a in alerts]
    if alert_ids:
        text, html = mail.render("alerte", **ctx)
        subject = f"[{b['nom']}] Alerte : {len(alert_ids)} point(s) critique(s) sur {result.target}"
        if _send(settings, "alerte", to, subject, text, html, client_id, scan_id, b=b):
            with session_scope(settings) as s:
                for a in s.scalars(select(Alerte).where(Alerte.id.in_(alert_ids))):
                    a.envoyee_le = datetime.now(timezone.utc)
    if send_report:
        send_report_mail(settings, scan_id)
    return alert_ids


def send_report_mail(settings: Settings, scan_id: str, to: str | None = None) -> bool:
    from .report import write_pdf

    with session_scope(settings) as s:
        row = s.get(Scan, scan_id)
        if row is None or row.statut != "terminé":
            return False
        result = row.result_model()
        client = row.client
        to = to or (recipient(client) if client else None)
        if not to:
            return False
        pdf = scan_dir(settings, scan_id) / "rapport.pdf"
        if not pdf.exists():
            write_pdf(result, pdf, row.marque)
        b = mail.branding(settings, client, unsubscribe=client is not None)
        ctx = dict(client=client, row=row, r=result, b=b, grade_text=GRADE_TEXT[result.grade],
                   SEV_LABEL=SEV_LABEL, espace_url=espace_url(settings, client), counts=result.counts(),
                   priorities=[f for f in result.confirmed_findings() if f.severity != Severity.info][:3],
                   preheader=f"Note {result.grade} ({result.score}/100) pour {result.target}")
        client_id = client.id if client else None
    text, html = mail.render("rapport", **ctx)
    subject = f"[{b['nom']}] Rapport d'exposition {result.target} : note {result.grade}"
    name = f"{b['nom'].lower().replace(' ', '-')}-{result.target}-{result.started_at:%Y-%m}.pdf"
    return _send(settings, "rapport", to, subject, text, html, client_id, scan_id,
                 [(name, pdf.read_bytes(), "application/pdf")], b=b)


def notify_admin(settings: Settings, subject: str, text: str) -> bool:
    admin = mail.SmtpConfig.from_env().admin
    if not admin:
        return False
    body, html = mail.render("admin", settings, sujet=subject, texte=text, admin_url=f"{settings.base_url}/admin",
                             preheader=subject)
    return _send(settings, "admin", admin, f"[VigiSurface] {subject}", body, html)


# ------------------------------------------------------------ analyse interne --

def internal_key(serveur_id: int, f: dict) -> str:
    ident = f.get("extra", {}).get("cve") or f.get("key") or f.get("title", "")
    return f"interne|{serveur_id}|{f['category']}|{ident}"[:400]


def internal_alertable(f: dict) -> bool:
    if f.get("accepted"):
        return False
    cat, sev, extra = f["category"], f["severity"], f.get("extra", {})
    if cat == "compromise":
        return True
    if cat == "vuln":
        return extra.get("priority") == "P1" or bool(extra.get("kev"))
    return cat == "drift" and sev in ("critical", "high")


def process_internal(settings: Settings, analyse_id: str) -> list[int]:
    """Après une analyse interne : alerte sur les nouveaux points critiques (P1, KEV, compromission, écart)."""
    with session_scope(settings) as s:
        row = s.get(AnalyseInterne, analyse_id)
        if row is None or row.statut != "terminé" or not row.resultat:
            return []
        client, serveur = row.client, row.serveur
        if client.offre_effective not in INTERNAL_OFFERS or not client.abonne or not client.alertes:
            return []
        prev = s.scalars(select(AnalyseInterne).where(AnalyseInterne.serveur_id == row.serveur_id,
                                                      AnalyseInterne.statut == "terminé",
                                                      AnalyseInterne.id != row.id,
                                                      AnalyseInterne.cree_le <= row.cree_le)
                         .order_by(AnalyseInterne.cree_le.desc()).limit(1)).first()
        known = {internal_key(serveur.id, f) for f in (prev.resultat or {}).get("findings", [])
                 if internal_alertable(f)} if prev else set()
        sev = {"critical": "critique", "high": "haute", "medium": "moyenne", "low": "basse", "info": "info"}
        alerts, seen = [], set()
        for f in row.resultat.get("findings", []):
            key = internal_key(serveur.id, f)
            if not internal_alertable(f) or key in known or key in seen:
                continue
            seen.add(key)
            extra = f.get("extra", {})
            titre = f["title"]
            if f["category"] == "vuln":
                titre = f"{extra.get('cve', '')} sur {extra.get('package', '?')} {extra.get('version', '')}".strip()
                titre += " (exploitée, KEV)" if extra.get("kev") else " (priorité P1)"
            alerts.append(Alerte(analyse_id=row.id, client_id=client.id, gravite=sev.get(f["severity"], "haute"),
                                 titre=f"{serveur.nom} : {titre}"[:300],
                                 detail=(f.get("recommendation") or f.get("detail") or "")[:2000], cle=key))
        if not alerts:
            return []
        s.add_all(alerts)
        s.flush()
        b = mail.branding(settings, client, unsubscribe=True)
        ctx = dict(b=b, alerts=alerts[:20], serveur=serveur.nom, verdict=row.verdict_label or row.verdict,
                   quand=row.fin or row.cree_le, espace_url=espace_url(settings, client),
                   preheader=f"Nouveau point critique sur {serveur.nom}")
        text, html = mail.render("alerte_interne", **ctx)
        to, client_id, nom = recipient(client), client.id, serveur.nom
        alert_ids = [a.id for a in alerts]
    subject = f"[{b['nom']}] Alerte : {len(alert_ids)} point(s) critique(s) sur {nom}"
    if _send(settings, "alerte", to, subject, text, html, client_id, None, b=b):
        with session_scope(settings) as s:
            for a in s.scalars(select(Alerte).where(Alerte.id.in_(alert_ids))):
                a.envoyee_le = datetime.now(timezone.utc)
    return alert_ids


def scan_refused(settings: Settings, scan_id: str, motif: str) -> None:
    with session_scope(settings) as s:
        row = s.get(Scan, scan_id)
        if row is None or row.origine != "planifié":
            return
        client = row.client.nom if row.client else "-"
        cible = row.cible
    notify_admin(settings, f"scan planifié refusé : {cible}",
                 f"Le scan mensuel de {cible} (client {client}) a été refusé.\nMotif : {motif}\n\n"
                 f"Renouveler l'autorisation signée puis relancer le scan depuis {settings.base_url}/admin.")


def authorization_reminders(settings: Settings, today: date | None = None, days: int = 30) -> list[str]:
    today = today or date.today()
    with session_scope(settings) as s:
        rows = s.scalars(select(Autorisation).where(Autorisation.revoquee_le.is_(None),
                                                    Autorisation.rappel_envoye_le.is_(None),
                                                    Autorisation.fin >= today,
                                                    Autorisation.fin <= today + timedelta(days=days))).all()
        refs = [(a.reference, a.client_nom, a.fin) for a in rows]
    if not refs:
        return []
    lines = "\n".join(f"- {ref} ({client}) : fin le {fin:%d/%m/%Y}" for ref, client, fin in refs)
    if notify_admin(settings, f"{len(refs)} autorisation(s) expirent bientôt",
                    f"Autorisations à faire renouveler avant expiration :\n{lines}\n\n"
                    "Sans renouvellement, les scans actifs mensuels seront refusés."):
        with session_scope(settings) as s:
            for a in s.scalars(select(Autorisation).where(Autorisation.reference.in_([r[0] for r in refs]))):
                a.rappel_envoye_le = datetime.now(timezone.utc)
    return [r[0] for r in refs]
