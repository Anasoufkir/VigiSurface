from __future__ import annotations

import os
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from prometheus_client import CollectorRegistry, generate_latest
from prometheus_client.core import GaugeMetricFamily
from sqlalchemy import func, select

from .config import Settings, get_settings
from .db import session_scope
from .db.models import Alerte, Autorisation, Cible, Client, Envoi, Scan
from .planning import aware
from .taches import queue_length


def _ts(dt: datetime | None) -> float:
    return aware(dt).timestamp() if dt else 0.0


def _newest_mtime(directory: Path, pattern: str) -> float:
    if not directory.is_dir():
        return 0.0
    files = list(directory.glob(pattern))
    return max((f.stat().st_mtime for f in files), default=0.0)


class VigiCollector:
    def __init__(self, settings: Settings):
        self.settings = settings

    def collect(self):
        s_ = self.settings
        now = datetime.now(timezone.utc)
        up = GaugeMetricFamily("vigisurface_base_ok", "1 si la base répond")
        try:
            with session_scope(s_) as s:
                by_status = dict(s.execute(select(Scan.statut, func.count()).group_by(Scan.statut)).all())
                last_ok = s.scalar(select(func.max(Scan.fin)).where(Scan.statut == "terminé"))
                last_24 = dict(s.execute(select(Scan.statut, func.count()).where(Scan.cree_le >= now - timedelta(days=1))
                                         .group_by(Scan.statut)).all())
                clients = s.execute(select(Client.offre, Client.statut, func.count())
                                    .group_by(Client.offre, Client.statut)).all()
                planned = s.scalars(select(Cible).where(Cible.mensuel.is_(True), Cible.prochain_scan.is_not(None))).all()
                late = sum(1 for c in planned if c.client.abonne and aware(c.prochain_scan) < now - timedelta(days=2))
                mail_err = s.scalar(select(func.count()).select_from(Envoi).where(
                    Envoi.statut == "erreur", Envoi.cree_le >= now - timedelta(days=1)))
                alerts = s.scalar(select(func.count()).select_from(Alerte).where(Alerte.cree_le >= now - timedelta(days=1)))
                expiring = s.scalar(select(func.count()).select_from(Autorisation).where(
                    Autorisation.revoquee_le.is_(None), Autorisation.fin >= date.today(),
                    Autorisation.fin <= date.today() + timedelta(days=30)))
            up.add_metric([], 1)
        except Exception:  # noqa: BLE001
            up.add_metric([], 0)
            yield up
            return
        yield up

        g = GaugeMetricFamily("vigisurface_scans", "Scans en base par statut", labels=["statut"])
        for statut in ("en_attente", "en_cours", "terminé", "refusé", "erreur"):
            g.add_metric([statut], by_status.get(statut, 0))
        yield g
        g = GaugeMetricFamily("vigisurface_scans_24h", "Scans créés sur 24 h par statut", labels=["statut"])
        for statut in ("terminé", "refusé", "erreur"):
            g.add_metric([statut], last_24.get(statut, 0))
        yield g
        yield GaugeMetricFamily("vigisurface_scan_dernier_succes_timestamp_seconds",
                                "Fin du dernier scan réussi", value=_ts(last_ok))
        g = GaugeMetricFamily("vigisurface_clients", "Clients par offre et statut", labels=["offre", "statut"])
        for offre, statut, n in clients:
            g.add_metric([offre, statut], n)
        yield g
        yield GaugeMetricFamily("vigisurface_cibles_planifiees", "Cibles en scan mensuel", value=len(planned))
        yield GaugeMetricFamily("vigisurface_cibles_en_retard", "Cibles abonnées dont le scan a plus de 2 jours de retard",
                                value=late)
        yield GaugeMetricFamily("vigisurface_envois_erreurs_24h", "E-mails en erreur sur 24 h", value=mail_err or 0)
        yield GaugeMetricFamily("vigisurface_alertes_24h", "Alertes créées sur 24 h", value=alerts or 0)
        yield GaugeMetricFamily("vigisurface_autorisations_expirant_30j", "Autorisations qui expirent sous 30 jours",
                                value=expiring or 0)
        qlen = queue_length(s_)
        yield GaugeMetricFamily("vigisurface_file_attente", "Scans en file Redis (-1 si Redis injoignable)",
                                value=-1 if qlen is None else qlen)
        hb = s_.heartbeat_file.stat().st_mtime if s_.heartbeat_file.exists() else 0.0
        yield GaugeMetricFamily("vigisurface_planificateur_battement_timestamp_seconds",
                                "Dernier passage du planificateur", value=hb)
        backups = Path(os.environ.get("VS_SAUVEGARDES_DIR", "/sauvegardes"))
        yield GaugeMetricFamily("vigisurface_sauvegarde_derniere_timestamp_seconds",
                                "Dernière sauvegarde PostgreSQL (0 si aucune)",
                                value=_newest_mtime(backups, "vigisurface-*.dump"))


def render(settings: Settings | None = None) -> bytes:
    registry = CollectorRegistry()
    registry.register(VigiCollector(settings or get_settings()))
    return generate_latest(registry)
