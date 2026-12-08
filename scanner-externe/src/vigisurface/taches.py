from __future__ import annotations

import os
import threading
from datetime import datetime, timezone

from .config import Settings, get_settings
from .db import session_scope
from .db.models import Scan
from .journal import Journal
from .models import Mode
from .report import write_pdf
from .scanner import ScanRefused, run_scan, scan_dir

QUEUE_NAME = "scans"
QUEUE_INTERNE = "interne"  # file distincte : une collecte d'agent n'attend pas la fin d'un scan externe
JOB_TIMEOUT = 4 * 3600
INTERNE_TIMEOUT = 1800


def _queue(settings: Settings, name: str = QUEUE_NAME):
    from redis import Redis
    from rq import Queue

    return Queue(name, connection=Redis.from_url(settings.redis_url), default_timeout=JOB_TIMEOUT)


def queue_length(settings: Settings) -> int | None:
    if not settings.redis_url:
        return None
    try:
        return len(_queue(settings))
    except Exception:  # noqa: BLE001
        return None


class ScanCancelled(Exception):
    pass


def enqueue(settings: Settings, func, *args, job_id: str | None = None, queue: str = QUEUE_NAME) -> None:
    """File Redis (RQ, un seul worker = un scan à la fois) ; sans Redis : fil local (développement)."""
    if os.environ.get("VS_TACHES_SYNCHRONES") == "1":
        func(*args)
    elif settings.redis_url:
        timeout = INTERNE_TIMEOUT if queue == QUEUE_INTERNE else JOB_TIMEOUT
        _queue(settings, queue).enqueue(func, *args, job_timeout=timeout, job_id=job_id)
    else:
        threading.Thread(target=func, args=args, daemon=True).start()


def enqueue_scan(settings: Settings, scan_id: str) -> None:
    enqueue(settings, execute_scan, scan_id, job_id=f"scan-{scan_id}")


def cancel_scan(settings: Settings, scan_id: str, operator: str = "") -> bool:
    """Arrête un scan en attente ou en cours : statut « annulé », tâche RQ annulée ou processus (nmap compris) tué."""
    with session_scope(settings) as s:
        row = s.get(Scan, scan_id)
        if row is None or row.statut not in ("en_attente", "en_cours"):
            return False
        was_running = row.statut == "en_cours"
        row.statut, row.message, row.fin = "annulé", f"Arrêté par {operator or 'l’administrateur'}", \
            datetime.now(timezone.utc)
        cible = row.cible
    if settings.redis_url:
        try:
            from redis import Redis
            from rq.command import send_stop_job_command
            from rq.job import Job

            conn = Redis.from_url(settings.redis_url)
            job_id = f"scan-{scan_id}"
            if was_running:
                send_stop_job_command(conn, job_id)
            else:
                Job.fetch(job_id, connection=conn).cancel()
        except Exception as exc:  # noqa: BLE001
            Journal(settings.journal_file).write("annulation_erreur", scan_id=scan_id, erreur=str(exc)[:300])
    Journal(settings.journal_file).write("scan_annule", scan_id=scan_id, cible=cible, operateur=operator)
    return True


def cancel_internal(settings: Settings, analyse_id: str, operator: str = "") -> bool:
    from .db.models import AnalyseInterne

    with session_scope(settings) as s:
        row = s.get(AnalyseInterne, analyse_id)
        if row is None or row.statut not in ("en_attente", "en_cours"):
            return False
        was_running = row.statut == "en_cours"
        row.statut, row.message, row.fin = "annulé", f"Arrêté par {operator or 'l’administrateur'}", \
            datetime.now(timezone.utc)
    if settings.redis_url:
        try:
            from redis import Redis
            from rq.command import send_stop_job_command
            from rq.job import Job

            conn = Redis.from_url(settings.redis_url)
            if was_running:
                send_stop_job_command(conn, f"interne-{analyse_id}")
            else:
                Job.fetch(f"interne-{analyse_id}", connection=conn).cancel()
        except Exception as exc:  # noqa: BLE001
            Journal(settings.journal_file).write("annulation_erreur", analyse=analyse_id, erreur=str(exc)[:300])
    Journal(settings.journal_file).write("analyse_interne_annulee", analyse=analyse_id, operateur=operator)
    return True


def _progress(settings: Settings, scan_id: str, message: str) -> None:
    with session_scope(settings) as s:
        row = s.get(Scan, scan_id)
        if row.statut == "annulé":
            raise ScanCancelled()
        row.message = message[:400]


def _set(settings: Settings, scan_id: str, **fields) -> None:
    with session_scope(settings) as s:
        row = s.get(Scan, scan_id)
        for k, v in fields.items():
            setattr(row, k, v)


def execute_scan(scan_id: str) -> str:
    settings = get_settings()
    with session_scope(settings) as s:
        row = s.get(Scan, scan_id)
        if row is None or row.statut != "en_attente":
            return "ignoré"
        row.statut, row.debut, row.message = "en_cours", datetime.now(timezone.utc), "Démarrage"
        target, mode, marque, client_id = row.cible, Mode(row.mode), row.marque, row.client_id
        operateur = row.operateur or row.origine
        test_bypass = row.origine in ("manuel", "cli")
    try:
        result = run_scan(target, mode, settings, operator=operateur, scan_id=scan_id, client_id=client_id,
                          progress=lambda m: _progress(settings, scan_id, m), test_bypass=test_bypass)
        _progress(settings, scan_id, "Génération du PDF")
        write_pdf(result, scan_dir(settings, scan_id) / "rapport.pdf", marque)
        counts = result.counts()
        _set(settings, scan_id, statut="terminé", message=f"Note {result.grade}", note=result.grade,
             score=result.score, critiques=counts["critique"], hautes=counts["haute"],
             constats=sum(1 for f in result.findings if f.confirmed),
             autorisation_ref=result.authorization_ref, resultat=result.model_dump(mode="json"),
             fin=datetime.now(timezone.utc))
    except ScanCancelled:
        return "annulé"
    except ScanRefused as exc:
        _set(settings, scan_id, statut="refusé", message=str(exc)[:400], fin=datetime.now(timezone.utc))
        after_refusal(settings, scan_id, str(exc))
        return "refusé"
    except Exception as exc:  # noqa: BLE001
        Journal(settings.journal_file).write("scan_erreur", scan_id=scan_id, cible=target, erreur=str(exc))
        _set(settings, scan_id, statut="erreur", message=str(exc)[:400], fin=datetime.now(timezone.utc))
        return "erreur"
    after_scan(settings, scan_id)
    return "terminé"


def after_scan(settings: Settings, scan_id: str) -> None:
    """Alertes critiques et envoi du rapport (scan planifié). Une erreur d'envoi ne fait pas échouer le scan."""
    from .alertes import process_scan

    try:
        process_scan(settings, scan_id)
    except Exception as exc:  # noqa: BLE001
        Journal(settings.journal_file).write("alerte_erreur", scan_id=scan_id, erreur=str(exc)[:300])


def after_refusal(settings: Settings, scan_id: str, motif: str) -> None:
    from .alertes import scan_refused

    try:
        scan_refused(settings, scan_id, motif)
    except Exception as exc:  # noqa: BLE001
        Journal(settings.journal_file).write("alerte_erreur", scan_id=scan_id, erreur=str(exc)[:300])
