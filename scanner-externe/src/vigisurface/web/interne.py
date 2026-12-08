"""Analyse interne (offres Complet et Continu) : administration, espace client, agent, scripts d'installation."""
from __future__ import annotations

import ipaddress
import re
import zlib
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from jinja2 import Environment, FileSystemLoader
from sqlalchemy import select

from .. import interne
from ..config import get_settings
from ..db import session_scope
from ..db.models import AnalyseInterne, Client, Serveur
from ..journal import Journal
from ..planning import activate_server_schedule
from .common import RateLimiter, client_ip, safe_id, templates

admin_router = APIRouter(prefix="/admin")
espace_router = APIRouter(prefix="/espace")
public_router = APIRouter()

INSTALL_DIR = Path(__file__).resolve().parents[1] / "installation"
INSTALL_FILES = {
    "install-agent.sh": "text/x-shellscript", "install-ssh.sh": "text/x-shellscript", "agent.sh": "text/x-shellscript",
    "vigisurface-agent.service": "text/plain", "vigisurface-agent.timer": "text/plain",
}
NOM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
HOTE_RE = re.compile(r"^[A-Za-z0-9.:-]{1,253}$")
agent_limiter = RateLimiter(1, 600)
upload_limiter = RateLimiter(10, 3600)
INTERNAL_OFFERS = ("complet", "continu")


def _journal():
    return Journal(get_settings().journal_file)


def _require_admin(request: Request) -> None:
    from .admin import require_admin

    require_admin(request)


def _source_ip(raw: str) -> str:
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return ""


def _render_install(name: str) -> str:
    settings = get_settings()
    env = Environment(loader=FileSystemLoader(INSTALL_DIR), autoescape=False, keep_trailing_newline=True)
    return env.get_template(name).render(
        base_url=settings.base_url, pin=interne.certificate_pin(settings) or "",
        public_key=interne.public_key(settings) or "", source_ip=_source_ip(settings.source_ip))


def install_commands(settings) -> dict:
    pin = interne.certificate_pin(settings)
    curl = "curl -fsS" + (f" -k --pinnedpubkey '{pin}'" if pin else "")
    base = settings.base_url
    return {
        "ssh": f"{curl} -o install-ssh.sh {base}/installation/install-ssh.sh && sudo bash install-ssh.sh",
        "agent": f"{curl} -o install-agent.sh {base}/installation/install-agent.sh && sudo bash install-agent.sh",
        "script": f"{curl} -o audit-collect.sh {base}/installation/audit-collect.sh && "
                  "sudo bash audit-collect.sh > collecte-$(hostname).txt",
        "pin": pin,
    }


# ------------------------------------------------------------------ public --

@public_router.get("/installation/audit-collect.sh")
def collector_download():
    return PlainTextResponse(interne.collector_script().decode("utf-8"), media_type="text/x-shellscript",
                             headers={"Content-Disposition": 'attachment; filename="audit-collect.sh"'})


@public_router.get("/installation/{name}")
def install_file(name: str):
    if name not in INSTALL_FILES:
        raise HTTPException(404)
    return PlainTextResponse(_render_install(name), media_type=INSTALL_FILES[name],
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@public_router.post("/api/agent/collecte")
async def agent_upload(request: Request):
    settings = get_settings()
    token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    with session_scope(settings) as s:
        srv = interne.server_for_token(s, token[:200])
        if srv is None:
            _journal().write("agent_refuse", ip=client_ip(request))
            return JSONResponse({"erreur": "jeton invalide"}, status_code=401)
        serveur_id, client = srv.id, srv.client
        if client.offre_effective != "continu" or not client.abonne:
            return JSONResponse({"erreur": "offre Continu inactive"}, status_code=403)
    key = f"agent:{serveur_id}"
    if agent_limiter.blocked(key):
        return JSONResponse({"erreur": "trop de collectes (une toutes les 10 minutes)"}, status_code=429)
    body = await request.body()
    if len(body) > interne.MAX_COLLECTE:
        return JSONResponse({"erreur": "collecte trop volumineuse"}, status_code=413)
    if request.headers.get("content-encoding", "").lower() == "gzip":
        try:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            body = d.decompress(body, interne.MAX_COLLECTE + 1)
            if len(body) > interne.MAX_COLLECTE or d.unconsumed_tail:
                return JSONResponse({"erreur": "collecte trop volumineuse"}, status_code=413)
        except zlib.error:
            return JSONResponse({"erreur": "gzip invalide"}, status_code=400)
    raw = body.decode("utf-8", "replace")
    try:
        analyse_id = interne.submit_collection(settings, serveur_id, raw, "agent", f"agent:{client_ip(request)}")
    except ValueError as exc:
        return JSONResponse({"erreur": str(exc)}, status_code=400)
    agent_limiter.hit(key)
    with session_scope(settings) as s:
        srv = s.get(Serveur, serveur_id)
        srv.agent_dernier_contact, srv.agent_silence_signale = datetime.now(timezone.utc), False
    return JSONResponse({"analyse": analyse_id, "etat": "reçue"}, status_code=202)


# ------------------------------------------------------------------- admin --

def _server(s, serveur_id: int) -> Serveur:
    srv = s.get(Serveur, serveur_id)
    if srv is None:
        raise HTTPException(404)
    return srv


def _analysis(s, analyse_id: str) -> AnalyseInterne:
    row = s.get(AnalyseInterne, safe_id(analyse_id))
    if row is None:
        raise HTTPException(404)
    return row


def servers_context(s, client: Client) -> dict:
    """Bloc « Serveurs » de la fiche client (admin)."""
    settings = get_settings()
    last: dict[int, AnalyseInterne] = {}
    rows = s.scalars(select(AnalyseInterne).where(AnalyseInterne.client_id == client.id)
                     .order_by(AnalyseInterne.cree_le.desc()).limit(60)).all()
    for r in rows:
        last.setdefault(r.serveur_id, r)
    return {"parc": client.parc, "analyses": rows, "derniere": last, "cle_publique": interne.public_key(settings),
            "install": install_commands(settings), "interne_ok": client.offre_effective in INTERNAL_OFFERS,
            "source_ip": _source_ip(settings.source_ip)}


@admin_router.post("/clients/{client_id}/serveurs")
def add_server(request: Request, client_id: int, nom: str = Form(...), methode: str = Form("ssh"),
               hote: str = Form(""), port: int = Form(22), utilisateur: str = Form("audit"),
               mode_ssh: str = Form("forced"), mensuel: bool = Form(False)):
    _require_admin(request)
    nom, hote, utilisateur = nom.strip(), hote.strip(), utilisateur.strip() or "audit"
    if methode not in interne.METHODES or mode_ssh not in ("forced", "push") or not NOM_RE.match(nom):
        raise HTTPException(400, "valeur invalide (nom : lettres, chiffres, . _ -)")
    if methode == "ssh" and (not HOTE_RE.match(hote) or not 1 <= port <= 65535
                             or not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", utilisateur)):
        raise HTTPException(400, "hôte, port ou utilisateur SSH invalide")
    settings = get_settings()
    with session_scope(settings) as s:
        c = s.get(Client, client_id)
        if c is None:
            raise HTTPException(404)
        if s.scalar(select(Serveur.id).where(Serveur.client_id == c.id, Serveur.nom == nom)):
            raise HTTPException(409, "ce nom de serveur existe déjà pour ce client")
        srv = Serveur(client_id=c.id, nom=nom, hote=hote if methode == "ssh" else "", port=port,
                      utilisateur=utilisateur, methode=methode, mode_ssh=mode_ssh, mensuel=mensuel and methode == "ssh")
        s.add(srv)
        s.flush()
        activate_server_schedule(settings, srv)
        _journal().write("serveur_ajoute", client=c.id, serveur=srv.id, nom=nom, methode=methode, hote=hote,
                         ip=client_ip(request))
    if methode == "ssh":
        interne.ensure_ssh_key(settings)
    return RedirectResponse(f"/admin/clients/{client_id}#serveurs", status_code=303)


@admin_router.post("/serveurs/{serveur_id}/supprimer")
def delete_server(request: Request, serveur_id: int):
    _require_admin(request)
    settings = get_settings()
    with session_scope(settings) as s:
        srv = _server(s, serveur_id)
        client_id = srv.client_id
        ids = list(s.scalars(select(AnalyseInterne.id).where(AnalyseInterne.serveur_id == srv.id)))
        s.delete(srv)
    import shutil

    for aid in ids:
        shutil.rmtree(interne.analysis_dir(settings, aid), ignore_errors=True)
    interne.reference_path(settings, serveur_id).unlink(missing_ok=True)
    _journal().write("serveur_supprime", serveur=serveur_id, analyses=len(ids), ip=client_ip(request))
    return RedirectResponse(f"/admin/clients/{client_id}#serveurs", status_code=303)


@admin_router.post("/serveurs/{serveur_id}/mensuel")
def toggle_server_monthly(request: Request, serveur_id: int):
    _require_admin(request)
    settings = get_settings()
    with session_scope(settings) as s:
        srv = _server(s, serveur_id)
        srv.mensuel = not srv.mensuel and srv.methode == "ssh"
        activate_server_schedule(settings, srv)
        client_id = srv.client_id
    return RedirectResponse(f"/admin/clients/{client_id}#serveurs", status_code=303)


@admin_router.post("/serveurs/{serveur_id}/analyser")
def analyse_ssh(request: Request, serveur_id: int, retour: str = ""):
    _require_admin(request)
    settings = get_settings()
    with session_scope(settings) as s:
        srv = _server(s, serveur_id)
        if srv.methode != "ssh":
            raise HTTPException(400, "serveur sans accès SSH : déposez une collecte ou utilisez l'agent")
        client_id = srv.client_id
    analyse_id = interne.start_ssh(settings, serveur_id, f"web:{client_ip(request)}")
    _journal().write("analyse_interne_demandee", analyse=analyse_id, serveur=serveur_id, ip=client_ip(request))
    if retour == "tableau":
        return RedirectResponse("/admin#interne", status_code=303)
    return RedirectResponse(f"/admin/clients/{client_id}#serveurs", status_code=303)


async def _read_upload(fichier: UploadFile) -> str:
    data = await fichier.read(interne.MAX_COLLECTE + 1)
    if len(data) > interne.MAX_COLLECTE:
        raise HTTPException(413, "collecte trop volumineuse (30 Mo max)")
    if data[:2] == b"\x1f\x8b":
        try:
            data = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, interne.MAX_COLLECTE + 1)
        except zlib.error:
            raise HTTPException(400, "archive gzip invalide")
    return data.decode("utf-8", "replace")


@admin_router.post("/serveurs/{serveur_id}/collecte")
async def admin_upload(request: Request, serveur_id: int, fichier: UploadFile = File(...)):
    _require_admin(request)
    settings = get_settings()
    with session_scope(settings) as s:
        client_id = _server(s, serveur_id).client_id
    raw = await _read_upload(fichier)
    try:
        interne.submit_collection(settings, serveur_id, raw, "script", f"web:{client_ip(request)}")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return RedirectResponse(f"/admin/clients/{client_id}#serveurs", status_code=303)


@admin_router.post("/serveurs/{serveur_id}/jeton", response_class=HTMLResponse)
def agent_token(request: Request, serveur_id: int):
    _require_admin(request)
    settings = get_settings()
    with session_scope(settings) as s:
        srv = _server(s, serveur_id)
        if srv.methode != "agent":
            raise HTTPException(400, "ce serveur n'utilise pas l'agent")
        nom, client_id, client_nom = srv.nom, srv.client_id, srv.client.nom
    token = interne.new_agent_token(settings, serveur_id)
    return templates.TemplateResponse(request, "admin/jeton_agent.html", {
        "jeton": token, "nom": nom, "client_id": client_id, "client_nom": client_nom,
        "install": install_commands(settings)})


@admin_router.get("/analyses/{analyse_id}", response_class=HTMLResponse)
def analysis_detail(request: Request, analyse_id: str):
    _require_admin(request)
    with session_scope() as s:
        row = _analysis(s, analyse_id)
        ctx = {"a": row, "base": "/admin", "admin": True}
        if row.resultat:
            ctx.update(interne.report_context(row))
        return templates.TemplateResponse(request, "analyse_detail.html", ctx)


@admin_router.get("/analyses/{analyse_id}/etat", response_class=HTMLResponse)
def analysis_state(request: Request, analyse_id: str):
    _require_admin(request)
    with session_scope() as s:
        return templates.TemplateResponse(request, "admin/_analyse.html", {"a": _analysis(s, analyse_id)})


@admin_router.post("/analyses/{analyse_id}/arreter")
def analysis_stop(request: Request, analyse_id: str):
    _require_admin(request)
    from ..taches import cancel_internal

    settings = get_settings()
    cancel_internal(settings, safe_id(analyse_id), operator=f"web:{client_ip(request)}")
    with session_scope(settings) as s:
        client_id = _analysis(s, analyse_id).client_id
    return RedirectResponse(f"/admin/clients/{client_id}#serveurs", status_code=303)


@admin_router.post("/analyses/{analyse_id}/reference", response_class=HTMLResponse)
def analysis_reference(request: Request, analyse_id: str, forcer: bool = Form(False)):
    _require_admin(request)
    settings = get_settings()
    try:
        blockers = interne.save_reference(settings, safe_id(analyse_id), force=forcer)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if blockers:
        return HTMLResponse('<p class="err">Référence refusée : indicateurs de compromission à investiguer d\'abord'
                            f' ({len(blockers)}). Cochez « forcer » seulement après investigation.</p>',
                            status_code=409)
    return RedirectResponse(f"/admin/analyses/{analyse_id}", status_code=303)


def _pdf_response(row: AnalyseInterne) -> FileResponse:
    if row.statut != "terminé":
        raise HTTPException(404)
    path = interne.write_internal_pdf(get_settings(), row.id)
    return FileResponse(path, media_type="application/pdf", filename=f"analyse-interne-{row.serveur.nom}-{row.id}.pdf")


def _technical(row: AnalyseInterne) -> FileResponse:
    path = interne.analysis_dir(get_settings(), row.id) / "rapport-technique.html"
    if row.statut != "terminé" or not path.exists():
        raise HTTPException(404)
    return FileResponse(path, media_type="text/html", filename=f"technique-{row.serveur.nom}-{row.id}.html",
                        content_disposition_type="attachment")


@admin_router.get("/analyses/{analyse_id}/rapport.pdf")
def admin_pdf(request: Request, analyse_id: str):
    _require_admin(request)
    with session_scope() as s:
        return _pdf_response(_analysis(s, analyse_id))


@admin_router.get("/analyses/{analyse_id}/technique.html")
def admin_technical(request: Request, analyse_id: str):
    _require_admin(request)
    with session_scope() as s:
        return _technical(_analysis(s, analyse_id))


@admin_router.get("/types-scan", response_class=HTMLResponse)
def scan_types(request: Request, client_id: int = 0):
    """Fragment HTMX du tableau de bord : types d'analyse proposés selon l'offre du client choisi."""
    _require_admin(request)
    with session_scope() as s:
        c = s.get(Client, client_id) if client_id else None
        return templates.TemplateResponse(request, "admin/_types_scan.html", {
            "c": c, "offre": c.offre_effective if c else "aucune",
            "cibles": c.cibles if c else [], "parc": c.parc if c else []})


# ------------------------------------------------------------------ espace --

def _espace_analysis(s, request: Request, analyse_id: str) -> AnalyseInterne:
    from .espace import _can_see, _me

    me = _me(s, request)
    row = s.get(AnalyseInterne, safe_id(analyse_id))
    if row is None or row.statut != "terminé" or not _can_see(me, row.client_id):
        raise HTTPException(404)
    return row


@espace_router.get("/analyses/{analyse_id}", response_class=HTMLResponse)
def espace_analysis(request: Request, analyse_id: str):
    from .espace import _me

    with session_scope() as s:
        row = _espace_analysis(s, request, analyse_id)
        ctx = {"a": row, "base": "/espace", "admin": False, "me": _me(s, request), **interne.report_context(row)}
        return templates.TemplateResponse(request, "analyse_detail.html", ctx)


@espace_router.get("/analyses/{analyse_id}/rapport.pdf")
def espace_pdf(request: Request, analyse_id: str):
    with session_scope() as s:
        return _pdf_response(_espace_analysis(s, request, analyse_id))


@espace_router.get("/analyses/{analyse_id}/technique.html")
def espace_technical(request: Request, analyse_id: str):
    with session_scope() as s:
        return _technical(_espace_analysis(s, request, analyse_id))


@espace_router.post("/serveurs/{serveur_id}/collecte")
async def espace_upload(request: Request, serveur_id: int, fichier: UploadFile = File(...)):
    from .espace import _can_see, _me

    settings = get_settings()
    with session_scope(settings) as s:
        me = _me(s, request)
        srv = s.get(Serveur, serveur_id)
        if srv is None or not _can_see(me, srv.client_id):
            raise HTTPException(404)
        if srv.client.offre_effective not in INTERNAL_OFFERS:
            raise HTTPException(403, "analyse interne non incluse dans l'offre")
        back = "/espace" if srv.client_id == me.id else f"/espace/clients/{srv.client_id}"
        me_id = me.id
    ip = client_ip(request)
    if upload_limiter.blocked(f"{me_id}"):
        raise HTTPException(429, "trop de dépôts, réessayez dans une heure")
    upload_limiter.hit(f"{me_id}")
    raw = await _read_upload(fichier)
    try:
        interne.submit_collection(settings, serveur_id, raw, "script", f"client:{me_id}:{ip}")
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return RedirectResponse(f"{back}?depot=ok#serveurs", status_code=303)


def espace_servers(s, client: Client) -> dict:
    last: dict[int, AnalyseInterne] = {}
    for r in s.scalars(select(AnalyseInterne).where(AnalyseInterne.client_id == client.id,
                                                    AnalyseInterne.statut == "terminé")
                       .order_by(AnalyseInterne.cree_le.desc()).limit(200)):
        last.setdefault(r.serveur_id, r)
    return {"parc": client.parc, "derniere": last, "interne_ok": client.offre_effective in INTERNAL_OFFERS,
            "install": install_commands(get_settings())}
