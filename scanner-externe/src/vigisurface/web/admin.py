from __future__ import annotations

import hmac
import os
import time
from datetime import date, datetime, timezone

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from pydantic import ValidationError
from sqlalchemy import func, select

from ..authz import Authorization, DbAuthorizationStore, validate_target
from ..config import get_settings
from ..db import session_scope
from ..db.models import Alerte, Autorisation, Cible, Client, Demande, Envoi, Scan
from ..journal import Journal
from ..models import Mode
from ..planning import activate_schedule, new_scan_row
from ..report import write_pdf
from ..scanner import scan_dir
from ..taches import enqueue_scan
from .interne import servers_context
from .common import RateLimiter, client_ip, history_chart, safe_id, scan_context, sign, templates, verify

router = APIRouter(prefix="/admin")
COOKIE = "vs_admin"
SESSION_TTL = 12 * 3600
login_limiter = RateLimiter(5, 900)
OFFRES = ["audit", "essentiel", "complet", "continu", "partenaire"]
NIVEAUX = ["essentiel", "complet", "continu"]
STATUTS = ["actif", "suspendu", "resilie"]


def _token() -> str:
    token = os.environ.get("VS_WEB_TOKEN", "")
    if len(token) < 16:
        raise RuntimeError("VS_WEB_TOKEN doit contenir au moins 16 caractères")
    return token


def _allowed_ip(request: Request) -> None:
    allowed = [i.strip() for i in os.environ.get("VS_ADMIN_IPS", "").replace(",", " ").split() if i.strip()]
    if allowed:
        import ipaddress

        ip = client_ip(request)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise HTTPException(404)
        if not any(addr in ipaddress.ip_network(n, strict=False) for n in allowed):
            raise HTTPException(404)


def require_admin(request: Request) -> None:
    _allowed_ip(request)
    if verify("admin", request.cookies.get(COOKIE), SESSION_TTL) != "admin":
        raise HTTPException(status_code=303, headers={"Location": "/admin/connexion"})


def _journal():
    return Journal(get_settings().journal_file)


@router.get("/connexion", response_class=HTMLResponse)
def login_page(request: Request):
    _allowed_ip(request)
    return templates.TemplateResponse(request, "admin/connexion.html", {"erreur": None})


@router.post("/connexion")
def login(request: Request, jeton: str = Form(...)):
    _allowed_ip(request)
    ip = client_ip(request)
    if login_limiter.blocked(ip):
        _journal().write("connexion_bloquee", ip=ip)
        return templates.TemplateResponse(request, "admin/connexion.html",
                                          {"erreur": "Trop de tentatives. Réessayez dans 15 minutes."},
                                          status_code=429)
    if not hmac.compare_digest(jeton.encode(), _token().encode()):
        login_limiter.hit(ip)
        _journal().write("connexion_echec", ip=ip)
        return templates.TemplateResponse(request, "admin/connexion.html", {"erreur": "Jeton incorrect."},
                                          status_code=401)
    login_limiter.reset(ip)
    _journal().write("connexion", ip=ip)
    resp = RedirectResponse("/admin", status_code=303)
    resp.set_cookie(COOKIE, sign("admin", "admin", int(time.time())), max_age=SESSION_TTL, httponly=True,
                    secure=True, samesite="strict", path="/")
    return resp


@router.post("/deconnexion")
def logout():
    resp = RedirectResponse("/admin/connexion", status_code=303)
    resp.delete_cookie(COOKIE, path="/")
    return resp


def _dashboard_ctx(s) -> dict:
    from ..db.models import AnalyseInterne

    settings = get_settings()
    return {
        "jobs": s.scalars(select(Scan).where(Scan.statut.in_(("en_attente", "en_cours")))
                          .order_by(Scan.cree_le)).all(),
        "analyses_en_cours": s.scalars(select(AnalyseInterne).where(
            AnalyseInterne.statut.in_(("en_attente", "en_cours"))).order_by(AnalyseInterne.cree_le)).all(),
        "analyses": s.scalars(select(AnalyseInterne).order_by(AnalyseInterne.cree_le.desc()).limit(20)).all(),
        "scans": s.scalars(select(Scan).order_by(Scan.cree_le.desc()).limit(40)).all(),
        "clients": s.scalars(select(Client).order_by(Client.nom)).all(),
        "journal": Journal(settings.journal_file).read(30),
        "today": date.today(),
    }


@router.get("", response_class=HTMLResponse)
def dashboard(request: Request):
    require_admin(request)
    with session_scope() as s:
        ctx = _dashboard_ctx(s)
        ctx.update(_extra_dashboard(s))
        return templates.TemplateResponse(request, "admin/index.html", ctx)


def _extra_dashboard(s) -> dict:
    return {
        "alertes": s.scalars(select(Alerte).order_by(Alerte.cree_le.desc()).limit(15)).all(),
        "envois": s.scalars(select(Envoi).order_by(Envoi.cree_le.desc()).limit(15)).all(),
        "demandes": s.scalars(select(Demande).where(Demande.statut == "nouvelle").order_by(Demande.cree_le.desc())
                              ).all(),
    }


@router.post("/scans", response_class=HTMLResponse)
def start_scan(request: Request, cible: str = Form(""), mode: str = Form(""), type: str = Form(""),
               marque: str = Form(""), client_id: int = Form(0)):
    """Lance l'analyse choisie : pré-audit passif, scan externe actif, analyse interne d'un serveur, ou les deux."""
    require_admin(request)
    from .. import interne
    from ..db.models import AnalyseInterne, Serveur

    settings = get_settings()
    kind = type or mode or "passif"
    operateur = f"web:{client_ip(request)}"
    fragments: list[str] = []
    internal_ids: list[int] = []
    with session_scope(settings) as s:
        client = s.get(Client, client_id) if client_id else None
        internal_ok = client is not None and client.offre_effective in ("complet", "continu")
        if kind.startswith("interne:") or kind == "complet":
            if not internal_ok:
                return templates.TemplateResponse(request, "admin/_job.html", {
                    "job": None, "erreur": "Analyse interne réservée aux offres Complet et Continu."})
            if kind == "complet":
                internal_ids = [srv.id for srv in client.parc if srv.methode == "ssh"]
            else:
                sid = kind.split(":", 1)[1]
                srv = s.get(Serveur, int(sid)) if sid.isdigit() else None
                if srv is None or srv.client_id != client.id or srv.methode != "ssh":
                    return templates.TemplateResponse(request, "admin/_job.html", {
                        "job": None, "erreur": "Serveur inconnu ou sans accès SSH."})
                internal_ids = [srv.id]
        row = None
        if kind in ("passif", "actif", "complet"):
            try:
                target = validate_target(cible)
            except ValueError as exc:
                return templates.TemplateResponse(request, "admin/_job.html", {"job": None, "erreur": str(exc)})
            row = new_scan_row(target, "passif" if kind == "passif" else "actif", "manuel", client,
                               marque=marque.strip() or None, operateur=operateur)
            s.add(row)
        elif not internal_ids:
            return templates.TemplateResponse(request, "admin/_job.html", {"job": None, "erreur": "Type inconnu."})
    analyses = [interne.start_ssh(settings, sid, operateur) for sid in internal_ids]
    if row is not None:
        enqueue_scan(settings, row.id)
    with session_scope(settings) as s:
        for aid in analyses:
            fragments.append(templates.get_template("admin/_analyse.html").render(a=s.get(AnalyseInterne, aid)))
        if row is not None:
            fragments.append(templates.get_template("admin/_job.html").render(job=s.get(Scan, row.id)))
    return HTMLResponse("".join(fragments))


def _back(path: str) -> str:
    return path if path.startswith("/admin") and "//" not in path and "\\" not in path else "/admin"


@router.post("/scans/{scan_id}/arreter", response_class=HTMLResponse)
def stop_scan(request: Request, scan_id: str, retour: str = ""):
    require_admin(request)
    from ..taches import cancel_scan

    cancel_scan(get_settings(), safe_id(scan_id), operator=f"web:{client_ip(request)}")
    if retour:
        return RedirectResponse(_back(retour), status_code=303)
    with session_scope() as s:
        return templates.TemplateResponse(request, "admin/_job.html", {"job": s.get(Scan, scan_id)})


@router.post("/scans/{scan_id}/relancer", response_class=HTMLResponse)
def restart_scan(request: Request, scan_id: str, retour: str = ""):
    require_admin(request)
    settings = get_settings()
    with session_scope(settings) as s:
        old = s.get(Scan, safe_id(scan_id))
        if old is None:
            raise HTTPException(404)
        if old.statut in ("en_attente", "en_cours"):
            raise HTTPException(409, "scan déjà en cours")
        row = new_scan_row(old.cible, old.mode, "manuel", old.client, old.cible_obj, marque=old.marque,
                           operateur=f"web:{client_ip(request)}")
        s.add(row)
    _journal().write("scan_relance", scan_id=row.id, depuis=scan_id, cible=row.cible, ip=client_ip(request))
    enqueue_scan(settings, row.id)
    if retour:
        return RedirectResponse(_back(retour), status_code=303)
    with session_scope() as s:
        return templates.TemplateResponse(request, "admin/_job.html", {"job": s.get(Scan, row.id)})


@router.get("/scans/{scan_id}/etat", response_class=HTMLResponse)
def job_state(request: Request, scan_id: str):
    require_admin(request)
    with session_scope() as s:
        row = s.get(Scan, safe_id(scan_id))
        if row is None:
            raise HTTPException(404)
        return templates.TemplateResponse(request, "admin/_job.html", {"job": row})


@router.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_detail(request: Request, scan_id: str):
    require_admin(request)
    with session_scope() as s:
        row = s.get(Scan, safe_id(scan_id))
        if row is None:
            raise HTTPException(404)
        ctx = scan_context(row)
        ctx.update(base="/admin", admin=True)
        return templates.TemplateResponse(request, "scan_detail.html", ctx)


def scan_pdf(row: Scan) -> FileResponse:
    settings = get_settings()
    path = scan_dir(settings, row.id) / "rapport.pdf"
    result = row.result_model()
    if result is None:
        raise HTTPException(404)
    if not path.exists():
        write_pdf(result, path, row.marque)
    return FileResponse(path, media_type="application/pdf", filename=f"vigisurface-{row.id}.pdf")


@router.post("/scans/{scan_id}/envoyer", response_class=HTMLResponse)
def send_report(request: Request, scan_id: str, destinataire: str = Form("")):
    require_admin(request)
    from ..alertes import send_report_mail

    to = destinataire.strip() or None
    if to and "@" not in to:
        raise HTTPException(400, "adresse invalide")
    ok = send_report_mail(get_settings(), safe_id(scan_id), to)
    msg = "Rapport envoyé." if ok else "Envoi impossible (aucun destinataire ou erreur SMTP, voir le journal)."
    return HTMLResponse(f'<span class="{"ok" if ok else "err"}">{msg}</span>')


@router.get("/scans/{scan_id}/rapport.pdf")
def download_pdf(request: Request, scan_id: str):
    require_admin(request)
    with session_scope() as s:
        row = s.get(Scan, safe_id(scan_id))
        if row is None:
            raise HTTPException(404)
        return scan_pdf(row)


@router.get("/scans/{scan_id}/resultat.json")
def download_json(request: Request, scan_id: str):
    require_admin(request)
    with session_scope() as s:
        row = s.get(Scan, safe_id(scan_id))
        if row is None or row.resultat is None:
            raise HTTPException(404)
        from fastapi.responses import JSONResponse

        return JSONResponse(row.resultat, headers={
            "Content-Disposition": f'attachment; filename="vigisurface-{row.id}.json"'})


# Clients ---------------------------------------------------------------------------------------

@router.get("/clients", response_class=HTMLResponse)
def clients(request: Request):
    require_admin(request)
    with session_scope() as s:
        rows = s.scalars(select(Client).order_by(Client.nom)).all()
        last = dict(s.execute(select(Scan.client_id, func.max(Scan.cree_le)).group_by(Scan.client_id)).all())
        return templates.TemplateResponse(request, "admin/clients.html", {
            "clients": rows, "last": last, "OFFRES": OFFRES, "NIVEAUX": NIVEAUX,
            "partenaires": [c for c in rows if c.est_partenaire], "erreur": None})


@router.post("/clients")
def create_client(request: Request, nom: str = Form(...), email: str = Form(...), offre: str = Form("audit"),
                  partenaire_id: int = Form(0), niveau: str = Form("essentiel"), marque: str = Form("")):
    require_admin(request)
    if offre not in OFFRES or niveau not in NIVEAUX or "@" not in email:
        raise HTTPException(400, "valeur invalide")
    with session_scope() as s:
        c = Client(nom=nom.strip()[:200], email=email.strip().lower()[:254],
                   offre="final" if partenaire_id else offre, niveau=niveau,
                   partenaire_id=partenaire_id or None, marque=marque.strip()[:60] or None)
        s.add(c)
        s.flush()
        _journal().write("client_cree", client=c.id, nom=c.nom, offre=c.offre, ip=client_ip(request))
        after_client_change(s, c)
        return RedirectResponse(f"/admin/clients/{c.id}", status_code=303)


def after_client_change(s, client: Client) -> None:
    """Synchronise l'abonnement Stripe (serveurs, clients finaux d'une ESN)."""
    from .. import facturation

    target = client.partenaire if client.partenaire_id else client
    if target is None:
        return
    s.flush()
    s.refresh(target)
    try:
        facturation.sync_subscription(get_settings(), target)
    except Exception as exc:  # noqa: BLE001
        _journal().write("facturation_erreur", client=target.id, erreur=str(exc)[:300])


def _client_ctx(s, client: Client) -> dict:
    scans = s.scalars(select(Scan).where(Scan.client_id == client.id).order_by(Scan.cree_le.desc())).all()
    auths = s.scalars(select(Autorisation).where(Autorisation.client_id == client.id)
                      .order_by(Autorisation.reference)).all()
    return {"c": client, "scans": scans, "auths": [(a, DbAuthorizationStore.to_model(a)) for a in auths],
            "trend": history_chart(scans), "today": date.today(), "OFFRES": OFFRES, "NIVEAUX": NIVEAUX,
            "STATUTS": STATUTS, "erreur": None}


def _load_client(s, client_id: int) -> Client:
    c = s.get(Client, client_id)
    if c is None:
        raise HTTPException(404)
    return c


@router.get("/clients/{client_id}", response_class=HTMLResponse)
def client_detail(request: Request, client_id: int):
    require_admin(request)
    with session_scope() as s:
        c = _load_client(s, client_id)
        ctx = _client_ctx(s, c)
        ctx.update(_extra_client(s, c))
        return templates.TemplateResponse(request, "admin/client.html", ctx)


def _extra_client(s, c) -> dict:
    from .. import facturation

    return {
        "items": facturation.line_items(c) if not c.partenaire_id else [],
        "total": facturation.monthly_total(c) if not c.partenaire_id else 0, "euros": facturation.euros,
        "alertes": s.scalars(select(Alerte).where(Alerte.client_id == c.id).order_by(Alerte.cree_le.desc())
                             .limit(30)).all(),
        "envois": s.scalars(select(Envoi).where(Envoi.client_id == c.id).order_by(Envoi.cree_le.desc())
                            .limit(30)).all(),
        **servers_context(s, c),
    }


@router.post("/clients/{client_id}")
def update_client(request: Request, client_id: int, nom: str = Form(...), email: str = Form(...),
                  offre: str = Form(...), niveau: str = Form("essentiel"), statut: str = Form("actif"),
                  marque: str = Form(""), serveurs: int = Form(0), notes: str = Form(""),
                  mois_offert: bool = Form(False)):
    require_admin(request)
    if statut not in STATUTS or niveau not in NIVEAUX or (offre not in OFFRES and offre != "final"):
        raise HTTPException(400, "valeur invalide")
    with session_scope() as s:
        c = _load_client(s, client_id)
        c.nom, c.email, c.niveau, c.statut = nom.strip()[:200], email.strip().lower()[:254], niveau, statut
        if not c.partenaire_id:
            c.offre = offre
        c.marque, c.serveurs, c.notes = marque.strip()[:60] or None, max(0, serveurs), notes[:4000]
        c.mois_offert = mois_offert
        _journal().write("client_modifie", client=c.id, offre=c.offre, statut=c.statut, ip=client_ip(request))
        after_client_change(s, c)
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@router.post("/clients/{client_id}/lien")
def send_login_link(request: Request, client_id: int):
    require_admin(request)
    import secrets
    from datetime import timedelta

    from .. import mail
    from ..alertes import _send
    from ..db.models import JetonConnexion
    from .espace import LINK_MINUTES, _hash

    settings = get_settings()
    token = secrets.token_urlsafe(32)
    with session_scope(settings) as s:
        c = _load_client(s, client_id)
        s.add(JetonConnexion(client_id=c.id, empreinte=_hash(token), ip=client_ip(request),
                             expire_le=datetime.now(timezone.utc) + timedelta(minutes=LINK_MINUTES)))
        b = mail.branding(settings, c)
        brand, to = b["nom"], c.email
    text, html = mail.render("lien", url=f"{settings.base_url}/espace/lien/{token}", minutes=LINK_MINUTES, b=b)
    _send(settings, "lien", to, f"[{brand}] Votre lien de connexion", text, html, client_id)
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@router.post("/demandes/{demande_id}/client")
def demande_to_client(request: Request, demande_id: int):
    require_admin(request)
    with session_scope() as s:
        d = s.get(Demande, demande_id)
        if d is None:
            raise HTTPException(404)
        offre = "partenaire" if d.offre == "partenaire" else "audit"
        notes = f"Contact : {d.nom}{' · ' + d.telephone if d.telephone else ''}\nOffre demandée : {d.offre}\n{d.message}"
        c = Client(nom=d.entreprise or d.nom, email=d.email, offre=offre, notes=notes)
        s.add(c)
        s.flush()
        d.statut, d.client_id = "convertie", c.id
        _journal().write("demande_convertie", demande=d.id, client=c.id, ip=client_ip(request))
        return RedirectResponse(f"/admin/clients/{c.id}", status_code=303)


@router.post("/demandes/{demande_id}/classer")
def demande_close(request: Request, demande_id: int):
    require_admin(request)
    with session_scope() as s:
        d = s.get(Demande, demande_id)
        if d is None:
            raise HTTPException(404)
        d.statut = "classée"
    return RedirectResponse("/admin", status_code=303)


@router.post("/clients/{client_id}/alertes")
def toggle_alerts(request: Request, client_id: int):
    require_admin(request)
    with session_scope() as s:
        c = _load_client(s, client_id)
        c.alertes = not c.alertes
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@router.post("/clients/{client_id}/rapports-email")
def toggle_report_mails(request: Request, client_id: int):
    require_admin(request)
    with session_scope() as s:
        c = _load_client(s, client_id)
        c.rapports_email = not c.rapports_email
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@router.post("/clients/{client_id}/cibles")
def add_cible(request: Request, client_id: int, valeur: str = Form(...), mode: Mode = Form(Mode.actif),
              jour: int = Form(1), mensuel: bool = Form(False)):
    require_admin(request)
    settings = get_settings()
    with session_scope(settings) as s:
        _load_client(s, client_id)
        try:
            target = validate_target(valeur)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        if s.scalar(select(Cible).where(Cible.client_id == client_id, Cible.valeur == target)):
            raise HTTPException(400, "cible déjà enregistrée")
        cible = Cible(client_id=client_id, valeur=target, mode=mode.value, jour=max(1, min(jour, 28)),
                      mensuel=mensuel)
        activate_schedule(settings, cible)
        s.add(cible)
        _journal().write("cible_ajoutee", client=client_id, cible=target, mode=mode.value, ip=client_ip(request))
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@router.post("/cibles/{cible_id}/basculer")
def toggle_cible(request: Request, cible_id: int):
    require_admin(request)
    settings = get_settings()
    with session_scope(settings) as s:
        c = s.get(Cible, cible_id)
        if c is None:
            raise HTTPException(404)
        c.mensuel = not c.mensuel
        activate_schedule(settings, c)
        return RedirectResponse(f"/admin/clients/{c.client_id}", status_code=303)


@router.post("/cibles/{cible_id}/scanner")
def scan_cible_now(request: Request, cible_id: int):
    require_admin(request)
    settings = get_settings()
    with session_scope(settings) as s:
        c = s.get(Cible, cible_id)
        if c is None:
            raise HTTPException(404)
        row = new_scan_row(c.valeur, c.mode, "manuel", c.client, c, operateur=f"web:{client_ip(request)}")
        s.add(row)
        client_id = c.client_id
    enqueue_scan(settings, row.id)
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


@router.post("/cibles/{cible_id}/supprimer")
def delete_cible(request: Request, cible_id: int):
    require_admin(request)
    with session_scope() as s:
        c = s.get(Cible, cible_id)
        if c is None:
            raise HTTPException(404)
        client_id = c.client_id
        _journal().write("cible_supprimee", client=client_id, cible=c.valeur, ip=client_ip(request))
        s.delete(c)
    return RedirectResponse(f"/admin/clients/{client_id}", status_code=303)


# Autorisations ---------------------------------------------------------------------------------

def _auths_ctx(request: Request, erreur: str | None = None) -> dict:
    with session_scope() as s:
        rows = s.scalars(select(Autorisation).order_by(Autorisation.revoquee_le.is_not(None),
                                                       Autorisation.reference)).all()
        clients = s.scalars(select(Client).order_by(Client.nom)).all()
    return {"auths": [(a, DbAuthorizationStore.to_model(a)) for a in rows], "clients": clients,
            "today": date.today(), "erreur_aut": erreur}


@router.get("/autorisations", response_class=HTMLResponse)
def authorizations(request: Request):
    require_admin(request)
    return templates.TemplateResponse(request, "admin/autorisations.html", _auths_ctx(request))


@router.post("/autorisations", response_class=HTMLResponse)
def add_authorization(request: Request, reference: str = Form(...), client: str = Form(""),
                      client_id: int = Form(0), domaines: str = Form(""), ips: str = Form(""),
                      debut: str = Form(...), fin: str = Form(...), document: str = Form("")):
    require_admin(request)
    settings = get_settings()
    erreur = None
    try:
        nom = client.strip()
        if client_id:
            with session_scope(settings) as s:
                nom = _load_client(s, client_id).nom
        auth = Authorization(
            reference=reference, client=nom or "?",
            domaines=[d for d in domaines.replace(",", " ").split() if d],
            ips=[i for i in ips.replace(",", " ").split() if i],
            debut=date.fromisoformat(debut), fin=date.fromisoformat(fin), signee=True,
            document=document.strip()[:300])
        DbAuthorizationStore(settings).add(auth, client_id or None)
        _journal().write("autorisation_ajoutee", reference=auth.reference, client=auth.client,
                         domaines=auth.domaines, ips=auth.ips, debut=auth.debut, fin=auth.fin,
                         signee=auth.signee, ip=client_ip(request))
    except (ValidationError, ValueError) as exc:
        erreur = "; ".join(e["msg"] for e in exc.errors())[:200] if isinstance(exc, ValidationError) \
            else str(exc).splitlines()[0][:200]
    return templates.TemplateResponse(request, "admin/_auths.html", _auths_ctx(request, erreur))


@router.post("/autorisations/{reference}/supprimer", response_class=HTMLResponse)
def remove_authorization(request: Request, reference: str):
    require_admin(request)
    if DbAuthorizationStore(get_settings()).remove(reference):
        _journal().write("autorisation_revoquee", reference=reference.upper(), ip=client_ip(request))
    return templates.TemplateResponse(request, "admin/_auths.html", _auths_ctx(request))


@router.get("/journal", response_class=HTMLResponse)
def journal(request: Request):
    require_admin(request)
    return templates.TemplateResponse(request, "admin/journal.html",
                                      {"journal": _journal().read(500), "now": datetime.now(timezone.utc)})
