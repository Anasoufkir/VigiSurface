from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time
from collections import defaultdict, deque
from datetime import date
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from ..authz import Authorization, AuthorizationStore
from ..config import get_settings
from ..journal import Journal
from ..models import Mode, ScanResult
from ..report import write_pdf
from ..scanner import ScanRefused, new_scan_id, run_scan, scan_dir

HERE = Path(__file__).parent
COOKIE = "vs_session"
SESSION_TTL = 12 * 3600
MAX_FAILURES = 5
FAILURE_WINDOW = 900

app = FastAPI(title="VigiSurface", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")

_jobs: dict[str, dict] = {}
_scan_lock = threading.Lock()
_failures: dict[str, deque] = defaultdict(deque)


def _token() -> str:
    token = os.environ.get("VS_WEB_TOKEN", "")
    if len(token) < 16:
        raise RuntimeError("VS_WEB_TOKEN doit contenir au moins 16 caractères")
    return token


def _sign(issued: int) -> str:
    mac = hmac.new(_token().encode(), f"session:{issued}".encode(), hashlib.sha256).hexdigest()
    return f"{issued}.{mac}"


def _valid_session(value: str | None) -> bool:
    if not value or "." not in value:
        return False
    issued_s, _ = value.split(".", 1)
    if not issued_s.isdigit() or time.time() - int(issued_s) > SESSION_TTL:
        return False
    return hmac.compare_digest(value, _sign(int(issued_s)))


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "inconnue"


def require_auth(request: Request) -> None:
    if not _valid_session(request.cookies.get(COOKIE)):
        raise HTTPException(status_code=303, headers={"Location": "/connexion"})


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/sante")
def health() -> dict:
    return {"etat": "ok"}


@app.get("/connexion", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request, "connexion.html", {"erreur": None})


@app.post("/connexion")
def login(request: Request, jeton: str = Form(...)):
    ip = _client_ip(request)
    now = time.time()
    fails = _failures[ip]
    while fails and now - fails[0] > FAILURE_WINDOW:
        fails.popleft()
    journal = Journal(get_settings().journal_file)
    if len(fails) >= MAX_FAILURES:
        journal.write("connexion_bloquee", ip=ip)
        return templates.TemplateResponse(request, "connexion.html",
                                          {"erreur": "Trop de tentatives. Réessayez dans 15 minutes."},
                                          status_code=429)
    if not hmac.compare_digest(jeton.encode(), _token().encode()):
        fails.append(now)
        journal.write("connexion_echec", ip=ip)
        return templates.TemplateResponse(request, "connexion.html", {"erreur": "Jeton incorrect."},
                                          status_code=401)
    fails.clear()
    journal.write("connexion", ip=ip)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(COOKIE, _sign(int(now)), max_age=SESSION_TTL, httponly=True, secure=True,
                    samesite="strict")
    return resp


@app.post("/deconnexion")
def logout():
    resp = RedirectResponse("/connexion", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


def _past_scans(limit: int = 30) -> list[ScanResult]:
    base = get_settings().scans_dir
    if not base.exists():
        return []
    out = []
    for d in sorted(base.iterdir(), reverse=True)[:limit]:
        f = d / "resultat.json"
        if f.exists():
            try:
                out.append(ScanResult.model_validate_json(f.read_text(encoding="utf-8")))
            except ValidationError:
                continue
    return out


def _context(request: Request) -> dict:
    settings = get_settings()
    return {
        "scans": _past_scans(),
        "jobs": {k: v for k, v in _jobs.items() if v["etat"] == "en cours"},
        "auths": AuthorizationStore(settings.authorizations_file).load(),
        "today": date.today(),
        "journal": Journal(settings.journal_file).read(30),
    }


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    require_auth(request)
    return templates.TemplateResponse(request, "index.html", _context(request))


def _worker(scan_id: str, target: str, mode: Mode, brand: str, ip: str) -> None:
    settings = get_settings()
    job = _jobs[scan_id]
    try:
        result = run_scan(target, mode, settings, operator=f"web:{ip}", scan_id=scan_id,
                          progress=lambda m: job.__setitem__("message", m))
        job["message"] = "Génération du PDF"
        (scan_dir(settings, scan_id) / "marque.txt").write_text(brand, encoding="utf-8")
        write_pdf(result, scan_dir(settings, scan_id) / "rapport.pdf", brand)
        job.update(etat="terminé", message=f"Note {result.grade}", grade=result.grade)
    except ScanRefused as exc:
        job.update(etat="refusé", message=str(exc))
    except Exception as exc:  # noqa: BLE001
        Journal(settings.journal_file).write("scan_erreur", scan_id=scan_id, cible=target, erreur=str(exc))
        job.update(etat="erreur", message=str(exc)[:300])
    finally:
        _scan_lock.release()


@app.post("/scans", response_class=HTMLResponse)
def start_scan(request: Request, cible: str = Form(...), mode: Mode = Form(Mode.passif),
               marque: str = Form("VigiSurface")):
    require_auth(request)
    marque = (marque.strip() or "VigiSurface")[:60]
    if not _scan_lock.acquire(blocking=False):
        return templates.TemplateResponse(request, "_job.html", {"scan_id": "-", "job": {
            "etat": "refusé", "message": "Un scan est déjà en cours. Réessayez après sa fin.", "cible": cible}})
    scan_id = new_scan_id()
    _jobs[scan_id] = {"etat": "en cours", "message": "Démarrage", "cible": cible.strip()[:253],
                      "mode": mode.value}
    threading.Thread(target=_worker, args=(scan_id, cible, mode, marque, _client_ip(request)),
                     daemon=True).start()
    return templates.TemplateResponse(request, "_job.html", {"scan_id": scan_id, "job": _jobs[scan_id]})


@app.get("/scans/{scan_id}/etat", response_class=HTMLResponse)
def job_state(request: Request, scan_id: str):
    require_auth(request)
    job = _jobs.get(scan_id)
    if job is None:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "_job.html", {"scan_id": scan_id, "job": job})


def _scan_file(scan_id: str, name: str) -> Path:
    if not all(c.isalnum() or c == "-" for c in scan_id):
        raise HTTPException(404)
    path = scan_dir(get_settings(), scan_id) / name
    if not path.exists():
        raise HTTPException(404)
    return path


@app.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_detail(request: Request, scan_id: str):
    require_auth(request)
    result = ScanResult.model_validate_json(_scan_file(scan_id, "resultat.json").read_text(encoding="utf-8"))
    from ..report import GRADE_TEXT, SEV_LABEL
    return templates.TemplateResponse(request, "detail.html", {
        "r": result, "findings": result.sorted_findings(), "counts": result.counts(),
        "grade_text": GRADE_TEXT[result.grade], "SEV_LABEL": SEV_LABEL,
        "services": sorted(result.services, key=lambda s: (s.ip, s.port)),
    })


@app.get("/scans/{scan_id}/rapport.pdf")
def download_pdf(request: Request, scan_id: str):
    require_auth(request)
    data = _scan_file(scan_id, "resultat.json")
    pdf = data.parent / "rapport.pdf"
    brand_file = data.parent / "marque.txt"
    brand = brand_file.read_text(encoding="utf-8") if brand_file.exists() else "VigiSurface"
    if not pdf.exists() or pdf.stat().st_mtime < Path(__file__).parent.parent.joinpath("templates", "rapport.html.j2").stat().st_mtime:
        write_pdf(ScanResult.model_validate_json(data.read_text(encoding="utf-8")), pdf, brand)
    return FileResponse(pdf, media_type="application/pdf",
                        filename=f"vigisurface-{scan_id}.pdf")


@app.get("/scans/{scan_id}/resultat.json")
def download_json(request: Request, scan_id: str):
    require_auth(request)
    return FileResponse(_scan_file(scan_id, "resultat.json"), media_type="application/json",
                        filename=f"vigisurface-{scan_id}.json")


@app.post("/autorisations", response_class=HTMLResponse)
def add_authorization(request: Request, reference: str = Form(...), client: str = Form(...),
                      domaines: str = Form(""), ips: str = Form(""), debut: str = Form(...),
                      fin: str = Form(...), signee: str = Form("")):
    require_auth(request)
    settings = get_settings()
    erreur = None
    try:
        auth = Authorization(
            reference=reference, client=client,
            domaines=[d for d in domaines.replace(",", " ").split() if d],
            ips=[i for i in ips.replace(",", " ").split() if i],
            debut=date.fromisoformat(debut), fin=date.fromisoformat(fin), signee=signee == "oui")
        AuthorizationStore(settings.authorizations_file).add(auth)
        Journal(settings.journal_file).write("autorisation_ajoutee", reference=auth.reference,
                                             client=auth.client, domaines=auth.domaines, ips=auth.ips,
                                             debut=auth.debut, fin=auth.fin, signee=auth.signee,
                                             ip=_client_ip(request))
    except (ValidationError, ValueError) as exc:
        erreur = str(exc).splitlines()[0][:200] if not isinstance(exc, ValidationError) else \
            "; ".join(e["msg"] for e in exc.errors())[:200]
    ctx = _context(request)
    ctx["erreur_aut"] = erreur
    return templates.TemplateResponse(request, "_auths.html", ctx)


@app.post("/autorisations/{reference}/supprimer", response_class=HTMLResponse)
def remove_authorization(request: Request, reference: str):
    require_auth(request)
    settings = get_settings()
    if AuthorizationStore(settings.authorizations_file).remove(reference):
        Journal(settings.journal_file).write("autorisation_revoquee", reference=reference.upper(),
                                             ip=_client_ip(request))
    return templates.TemplateResponse(request, "_auths.html", _context(request))
