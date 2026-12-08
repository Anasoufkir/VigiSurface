from __future__ import annotations

import shutil
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import delete, select

from .config import Settings
from .db import session_scope
from .db.models import AnalyseInterne, Cible, Client, Demande, JetonConnexion, Scan, Serveur
from .journal import Journal
from .scanner import new_scan_id, scan_dir


def aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def in_window(settings: Settings, now: datetime) -> bool:
    sh, sm, eh, em = settings.window()
    local = now.astimezone(ZoneInfo(settings.timezone)).time()
    start, end = time(sh, sm), time(eh, em)
    if start <= end:
        return start <= local < end
    return local >= start or local < end


def next_run(settings: Settings, after: datetime, jour: int) -> datetime:
    """Prochain passage : jour `jour` du mois, à l'ouverture de la fenêtre de scan (heure locale)."""
    tz = ZoneInfo(settings.timezone)
    sh, sm, _, _ = settings.window()
    local = after.astimezone(tz)
    jour = max(1, min(jour, 28))
    year, month = local.year, local.month
    for _ in range(3):
        candidate = datetime(year, month, jour, sh, sm, tzinfo=tz)
        if candidate > local:
            return candidate.astimezone(timezone.utc)
        month += 1
        if month > 12:
            year, month = year + 1, 1
    raise RuntimeError("calcul de date impossible")


def new_scan_row(target: str, mode: str, origine: str, client: Client | None = None,
                 cible: Cible | None = None, marque: str | None = None, operateur: str = "") -> Scan:
    return Scan(id=new_scan_id(), cible=target, mode=mode, origine=origine,
                client_id=client.id if client else None, cible_id=cible.id if cible else None,
                marque=(marque or (client.marque_rapport if client else "VigiSurface"))[:60],
                operateur=operateur[:80], statut="en_attente", message="En file d'attente")


def schedule_due(settings: Settings, now: datetime | None = None) -> list[str]:
    """Crée les scans mensuels arrivés à échéance. Hors fenêtre : rien (VPS partagé)."""
    from .taches import enqueue_scan

    now = now or datetime.now(timezone.utc)
    if not in_window(settings, now):
        return []
    created: list[str] = []
    with session_scope(settings) as s:
        cibles = s.scalars(select(Cible).where(Cible.mensuel.is_(True), Cible.prochain_scan.is_not(None),
                                               Cible.prochain_scan <= now)).all()
        for c in cibles:
            client = c.client
            c.prochain_scan = next_run(settings, now, c.jour)
            if not client.abonne:
                Journal(settings.journal_file).write("planification_ignoree", cible=c.valeur,
                                                     client=client.nom, motif="pas d'abonnement actif")
                continue
            busy = s.scalar(select(Scan.id).where(Scan.cible_id == c.id,
                                                  Scan.statut.in_(("en_attente", "en_cours"))))
            if busy:
                continue
            row = new_scan_row(c.valeur, c.mode, "planifié", client, c, operateur="planificateur")
            s.add(row)
            created.append(row.id)
    for scan_id in created:
        enqueue_scan(settings, scan_id)
    if created:
        Journal(settings.journal_file).write("planification", scans=created)
    return created


def server_day(serveur_id: int) -> int:
    return serveur_id % 28 + 1  # analyses mensuelles réparties sur le mois


def schedule_internal(settings: Settings, now: datetime | None = None) -> list[str]:
    """Analyses SSH mensuelles (offres Complet et Continu), dans la fenêtre de scan uniquement."""
    from .interne import start_ssh

    now = now or datetime.now(timezone.utc)
    if not in_window(settings, now):
        return []
    due: list[int] = []
    with session_scope(settings) as s:
        rows = s.scalars(select(Serveur).where(Serveur.methode == "ssh", Serveur.mensuel.is_(True),
                                               Serveur.prochaine_analyse.is_not(None),
                                               Serveur.prochaine_analyse <= now)).all()
        for srv in rows:
            srv.prochaine_analyse = next_run(settings, now, server_day(srv.id))
            client = srv.client
            if not client.abonne or client.offre_effective not in ("complet", "continu"):
                continue
            busy = s.scalar(select(AnalyseInterne.id).where(AnalyseInterne.serveur_id == srv.id,
                                                            AnalyseInterne.statut.in_(("en_attente", "en_cours"))))
            if not busy:
                due.append(srv.id)
    created = [start_ssh(settings, sid, "planificateur", origine="planifié") for sid in due]
    if created:
        Journal(settings.journal_file).write("planification_interne", analyses=created)
    return created


def activate_server_schedule(settings: Settings, serveur: Serveur, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    serveur.prochaine_analyse = next_run(settings, now, server_day(serveur.id or 0)) \
        if serveur.mensuel and serveur.methode == "ssh" else None


def activate_schedule(settings: Settings, cible: Cible, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    cible.prochain_scan = next_run(settings, now, cible.jour) if cible.mensuel else None


def purge(settings: Settings, now: datetime | None = None) -> int:
    """RGPD : supprime les scans plus anciens que la durée de conservation."""
    now = now or datetime.now(timezone.utc)
    limit = now - timedelta(days=30 * settings.retention_months)
    with session_scope(settings) as s:
        ids = list(s.scalars(select(Scan.id).where(Scan.cree_le < limit)))
        if ids:
            s.execute(delete(Scan).where(Scan.id.in_(ids)))
        s.execute(delete(Demande).where(Demande.cree_le < limit))
        s.execute(delete(JetonConnexion).where(JetonConnexion.expire_le < now - timedelta(days=1)))
    with session_scope(settings) as s:
        aids = list(s.scalars(select(AnalyseInterne.id).where(AnalyseInterne.cree_le < limit)))
        if aids:
            s.execute(delete(AnalyseInterne).where(AnalyseInterne.id.in_(aids)))
    for scan_id in ids:
        shutil.rmtree(scan_dir(settings, scan_id), ignore_errors=True)
    for aid in aids:
        shutil.rmtree(settings.data_dir / "interne" / aid, ignore_errors=True)
    if ids or aids:
        Journal(settings.journal_file).write("purge_rgpd", scans=len(ids), analyses=len(aids), avant=limit.date())
    return len(ids) + len(aids)


def heartbeat(settings: Settings) -> None:
    settings.heartbeat_file.parent.mkdir(parents=True, exist_ok=True)
    settings.heartbeat_file.write_text(datetime.now(timezone.utc).isoformat(), encoding="utf-8")
