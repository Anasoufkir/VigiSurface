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
JOB_TIMEOUT = 4 * 3600


def _queue(settings: Settings):
    from redis import Redis
    from rq import Queue

    return Queue(QUEUE_NAME, connection=Redis.from_url(settings.redis_url), default_timeout=JOB_TIMEOUT)


def queue_length(settings: Settings) -> int | None:
    if not settings.redis_url:
        return None
    try:
        return len(_queue(settings))
    except Exception:  # noqa: BLE001
        return None


def enqueue(settings: Settings, func, *args) -> None:
    """File Redis (RQ, un seul worker = un scan à la fois) ; sans Redis : fil local (développement)."""
    if os.environ.get("VS_TACHES_SYNCHRONES") == "1":
        func(*args)
    elif settings.redis_url:
        _queue(settings).enqueue(func, *args, job_timeout=JOB_TIMEOUT)
    else:
        threading.Thread(target=func, args=args, daemon=True).start()


def enqueue_scan(settings: Settings, scan_id: str) -> None:
    enqueue(settings, execute_scan, scan_id)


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
    try:
        result = run_scan(target, mode, settings, operator=operateur, scan_id=scan_id, client_id=client_id,
                          progress=lambda m: _set(settings, scan_id, message=m[:400]))
        _set(settings, scan_id, message="Génération du PDF")
        write_pdf(result, scan_dir(settings, scan_id) / "rapport.pdf", marque)
        counts = result.counts()
        _set(settings, scan_id, statut="terminé", message=f"Note {result.grade}", note=result.grade,
             score=result.score, critiques=counts["critique"], hautes=counts["haute"],
             constats=sum(1 for f in result.findings if f.confirmed),
             autorisation_ref=result.authorization_ref, resultat=result.model_dump(mode="json"),
             fin=datetime.now(timezone.utc))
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
