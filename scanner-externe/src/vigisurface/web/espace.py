from __future__ import annotations

import hashlib
import secrets
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import select

from .. import facturation, mail
from ..alertes import _send
from ..authz import DbAuthorizationStore
from ..config import get_settings
from ..db import session_scope
from ..db.models import Alerte, Client, JetonConnexion, Scan
from ..journal import Journal
from ..planning import aware
from .admin import scan_pdf
from .common import RateLimiter, client_ip, history_chart, safe_id, scan_context, sign, templates, verify

router = APIRouter(prefix="/espace")
COOKIE = "vs_client"
SESSION_TTL = 7 * 24 * 3600
LINK_MINUTES = 20
ip_limiter = RateLimiter(5, 900)
email_limiter = RateLimiter(3, 900)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def current_client_id(request: Request) -> int:
    value = verify("client", request.cookies.get(COOKIE), SESSION_TTL)
    if not value or not value.isdigit():
        raise HTTPException(status_code=303, headers={"Location": "/espace/connexion"})
    return int(value)


def _me(s, request: Request) -> Client:
    c = s.get(Client, current_client_id(request))
    if c is None:
        raise HTTPException(status_code=303, headers={"Location": "/espace/connexion"})
    return c


def _can_see(me: Client, client_id: int | None) -> bool:
    if client_id is None:
        return False
    return client_id == me.id or any(f.id == client_id for f in me.clients_finaux)


@router.get("/connexion", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request, "espace/connexion.html", {"envoye": False})


@router.post("/connexion", response_class=HTMLResponse)
def request_link(request: Request, email: str = Form(...)):
    settings = get_settings()
    ip, email = client_ip(request), email.strip().lower()[:254]
    if ip_limiter.blocked(ip) or email_limiter.blocked(email):
        return templates.TemplateResponse(request, "espace/connexion.html", {
            "envoye": False, "erreur": "Trop de demandes. Réessayez dans 15 minutes."}, status_code=429)
    ip_limiter.hit(ip)
    email_limiter.hit(email)
    with session_scope(settings) as s:
        rows = s.scalars(select(Client).where(Client.email == email).order_by(Client.offre != "partenaire",
                                                                             Client.id.desc())).all()
        client = rows[0] if rows else None
        token = None
        if client is not None:
            token = secrets.token_urlsafe(32)
            s.add(JetonConnexion(client_id=client.id, empreinte=_hash(token), ip=ip,
                                 expire_le=datetime.now(timezone.utc) + timedelta(minutes=LINK_MINUTES)))
            b = mail.branding(settings, client)
            brand, cid = b["nom"], client.id
    if token:
        ctx = {"url": f"{settings.base_url}/espace/lien/{token}", "minutes": LINK_MINUTES, "b": b}
        text, html = mail.render("lien", **ctx)
        _send(settings, "lien", email, f"[{brand}] Votre lien de connexion", text, html, cid)
    Journal(settings.journal_file).write("lien_demande", ip=ip, connu=token is not None)
    return templates.TemplateResponse(request, "espace/connexion.html", {"envoye": True})


@router.get("/lien/{token}", response_class=HTMLResponse)
def link_page(request: Request, token: str):
    return templates.TemplateResponse(request, "espace/lien.html", {"token": token[:100]})


@router.post("/lien/{token}")
def use_link(request: Request, token: str):
    settings = get_settings()
    with session_scope(settings) as s:
        row = s.scalar(select(JetonConnexion).where(JetonConnexion.empreinte == _hash(token[:100])))
        now = datetime.now(timezone.utc)
        if row is None or row.utilise_le is not None or aware(row.expire_le) < now:
            return templates.TemplateResponse(request, "espace/connexion.html", {
                "envoye": False, "erreur": "Lien expiré ou déjà utilisé. Demandez-en un nouveau."}, status_code=400)
        row.utilise_le = now
        client_id = row.client_id
    Journal(settings.journal_file).write("connexion_client", client=client_id, ip=client_ip(request))
    resp = RedirectResponse("/espace", status_code=303)
    resp.set_cookie(COOKIE, sign("client", str(client_id), int(time.time())), max_age=SESSION_TTL,
                    httponly=True, secure=True, samesite="strict", path="/")
    return resp


@router.post("/deconnexion")
def logout():
    resp = RedirectResponse("/espace/connexion", status_code=303)
    resp.delete_cookie(COOKIE, path="/")
    return resp


def _last_scans(s, client_ids: list[int]) -> dict[int, Scan]:
    out: dict[int, Scan] = {}
    for row in s.scalars(select(Scan).where(Scan.client_id.in_(client_ids), Scan.statut == "terminé")
                         .order_by(Scan.cree_le.desc())):
        out.setdefault(row.client_id, row)
    return out


@router.get("", response_class=HTMLResponse)
def home(request: Request):
    with session_scope() as s:
        me = _me(s, request)
        ctx = {"me": me, "offre": facturation.OFFRES.get(me.offre_effective)}
        if me.est_partenaire:
            finals = sorted(me.clients_finaux, key=lambda c: c.nom.lower())
            ctx.update(finals=finals, last=_last_scans(s, [f.id for f in finals]),
                       total=facturation.monthly_total(me), euros=facturation.euros,
                       prices=facturation.tier_prices(len(facturation.active_finals(me))),
                       NIVEAUX=facturation.NIVEAUX)
            return templates.TemplateResponse(request, "espace/partenaire.html", ctx)
        ctx.update(_client_view(s, me))
        return templates.TemplateResponse(request, "espace/index.html", ctx)


def _client_view(s, c: Client) -> dict:
    scans = s.scalars(select(Scan).where(Scan.client_id == c.id, Scan.statut == "terminé")
                      .order_by(Scan.cree_le.desc())).all()
    alerts = s.scalars(select(Alerte).where(Alerte.client_id == c.id).order_by(Alerte.cree_le.desc())
                       .limit(10)).all()
    from .interne import espace_servers

    return {"c": c, "scans": scans, "trend": history_chart(scans), "alertes": alerts, "cibles": c.cibles,
            **espace_servers(s, c)}


@router.get("/clients/{client_id}", response_class=HTMLResponse)
def final_client(request: Request, client_id: int):
    with session_scope() as s:
        me = _me(s, request)
        if not me.est_partenaire or not _can_see(me, client_id) or client_id == me.id:
            raise HTTPException(404)
        c = s.get(Client, client_id)
        ctx = {"me": me, **_client_view(s, c), "partner_view": True}
        return templates.TemplateResponse(request, "espace/index.html", ctx)


@router.post("/clients")
def add_final(request: Request, nom: str = Form(...), email: str = Form(""), niveau: str = Form("essentiel")):
    settings = get_settings()
    if niveau not in facturation.NIVEAUX or not nom.strip():
        raise HTTPException(400, "valeur invalide")
    with session_scope(settings) as s:
        me = _me(s, request)
        if not me.est_partenaire:
            raise HTTPException(403)
        c = Client(nom=nom.strip()[:200], email=(email.strip().lower() or me.email)[:254], offre="final",
                   niveau=niveau, partenaire_id=me.id)
        s.add(c)
        s.flush()
        s.refresh(me)
        Journal(settings.journal_file).write("client_final_ajoute", partenaire=me.id, client=c.id, niveau=niveau,
                                             ip=client_ip(request))
        _sync(settings, me)
    return RedirectResponse("/espace", status_code=303)


@router.post("/clients/{client_id}")
def update_final(request: Request, client_id: int, niveau: str = Form(...), statut: str = Form("actif")):
    settings = get_settings()
    if niveau not in facturation.NIVEAUX or statut not in ("actif", "resilie"):
        raise HTTPException(400, "valeur invalide")
    with session_scope(settings) as s:
        me = _me(s, request)
        if not me.est_partenaire or not _can_see(me, client_id) or client_id == me.id:
            raise HTTPException(404)
        c = s.get(Client, client_id)
        c.niveau, c.statut = niveau, statut
        Journal(settings.journal_file).write("client_final_modifie", partenaire=me.id, client=c.id, niveau=niveau,
                                             statut=statut, ip=client_ip(request))
        _sync(settings, me)
    return RedirectResponse("/espace", status_code=303)


def _sync(settings, partner: Client) -> None:
    try:
        facturation.sync_subscription(settings, partner)
    except Exception as exc:  # noqa: BLE001
        Journal(settings.journal_file).write("facturation_erreur", client=partner.id, erreur=str(exc)[:300])


@router.post("/marque")
def set_brand(request: Request, marque: str = Form("")):
    with session_scope() as s:
        me = _me(s, request)
        if not me.est_partenaire:
            raise HTTPException(403)
        me.marque = marque.strip()[:60] or None
    return RedirectResponse("/espace", status_code=303)


def _scan_for(s, request: Request, scan_id: str) -> Scan:
    me = _me(s, request)
    row = s.get(Scan, safe_id(scan_id))
    if row is None or row.statut != "terminé" or not _can_see(me, row.client_id):
        raise HTTPException(404)
    return row


@router.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_detail(request: Request, scan_id: str):
    with session_scope() as s:
        row = _scan_for(s, request, scan_id)
        ctx = scan_context(row)
        ctx.update(base="/espace", admin=False, me=_me(s, request))
        return templates.TemplateResponse(request, "scan_detail.html", ctx)


@router.get("/scans/{scan_id}/rapport.pdf")
def scan_report(request: Request, scan_id: str):
    with session_scope() as s:
        return scan_pdf(_scan_for(s, request, scan_id))


@router.get("/scans/{scan_id}/resultat.json")
def scan_json(request: Request, scan_id: str):
    with session_scope() as s:
        row = _scan_for(s, request, scan_id)
        return JSONResponse(row.resultat, headers={
            "Content-Disposition": f'attachment; filename="vigisurface-{row.id}.json"'})


@router.get("/abonnement", response_class=HTMLResponse)
def subscription(request: Request, paiement: str = ""):
    with session_scope() as s:
        me = _me(s, request)
        offers = [facturation.OFFRES[c] for c in facturation.PAYANTES]
        return templates.TemplateResponse(request, "espace/abonnement.html", {
            "me": me, "offers": offers, "paiement": paiement, "euros": facturation.euros,
            "total": facturation.monthly_total(me), "configured": facturation.configured(),
            "items": facturation.line_items(me), "erreur": None,
            "ANNUAL": facturation.ANNUAL_MONTHS})


@router.post("/abonnement")
def subscribe(request: Request, offre: str = Form(...), periodicite: str = Form("mensuel")):
    settings = get_settings()
    with session_scope(settings) as s:
        me = _me(s, request)
        if offre not in (*facturation.PAYANTES, "partenaire"):
            raise HTTPException(400)
        try:
            url = facturation.checkout_url(settings, me, offre, periodicite)
        except facturation.BillingError as exc:
            return templates.TemplateResponse(request, "espace/abonnement.html", {
                "me": me, "offers": [facturation.OFFRES[c] for c in facturation.PAYANTES], "paiement": "",
                "euros": facturation.euros, "total": facturation.monthly_total(me),
                "configured": facturation.configured(), "items": facturation.line_items(me),
                "erreur": str(exc), "ANNUAL": facturation.ANNUAL_MONTHS}, status_code=400)
        Journal(settings.journal_file).write("paiement_demarre", client=me.id, offre=offre, periodicite=periodicite)
    return RedirectResponse(url, status_code=303)


@router.post("/facturation")
def billing_portal(request: Request):
    settings = get_settings()
    with session_scope(settings) as s:
        me = _me(s, request)
        try:
            url = facturation.portal_url(settings, me)
        except facturation.BillingError as exc:
            raise HTTPException(400, str(exc))
    return RedirectResponse(url, status_code=303)


@router.get("/autorisation", response_class=HTMLResponse)
def authorization_form(request: Request, client_id: int = 0):
    settings = get_settings()
    with session_scope(settings) as s:
        me = _me(s, request)
        c = me
        if client_id and client_id != me.id:
            if not _can_see(me, client_id):
                raise HTTPException(404)
            c = s.get(Client, client_id)
        auths = DbAuthorizationStore(settings, c.id).rows()
        return templates.TemplateResponse(request, "espace/autorisation.html", {
            "me": me, "c": c, "cibles": c.cibles, "settings": settings,
            "auths": [a for a in auths if a.client_id == c.id],
            "offre": facturation.OFFRES.get(c.offre_effective)})
