from __future__ import annotations

import os
import re

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .. import facturation
from ..alertes import notify_admin
from ..config import get_settings
from ..db import session_scope
from ..db.models import Demande
from ..journal import Journal
from .common import RateLimiter, client_ip, templates

router = APIRouter()
demande_limiter = RateLimiter(3, 3600)
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}\.[a-z]{2,63}$", re.I)


def editor() -> dict:
    env = os.environ.get
    return {
        "nom": env("VS_EDITEUR_NOM", "Anas OUFKIR, entrepreneur individuel (VigiSurface)"),
        "siret": env("VS_EDITEUR_SIRET", "[SIRET à compléter]"),
        "adresse": env("VS_EDITEUR_ADRESSE", "[adresse à compléter]"),
        "email": env("VS_EDITEUR_EMAIL", "contact@vigisurface.fr"),
        "hebergeur": env("VS_HEBERGEUR", "OVH SAS, 2 rue Kellermann, 59100 Roubaix, France"),
        "tva": env("VS_MENTION_TVA", "TVA non applicable, art. 293 B du CGI"),
    }


def _ctx(**kw) -> dict:
    return {"offres": list(facturation.OFFRES.values()), "euros": facturation.euros,
            "paliers": facturation.PALIERS_PARTENAIRE, "editeur": editor(), **kw}


@router.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse(request, "public/accueil.html", _ctx(envoye=False, erreur=None))


@router.post("/audit-gratuit", response_class=HTMLResponse)
def free_audit(request: Request, nom: str = Form(...), entreprise: str = Form(...), email: str = Form(...),
               domaine: str = Form(...), message: str = Form(""), consentement: str = Form(""),
               site: str = Form("")):
    settings = get_settings()
    ip = client_ip(request)
    erreur = None
    if site:  # champ piège invisible
        return templates.TemplateResponse(request, "public/accueil.html", _ctx(envoye=True, erreur=None))
    if demande_limiter.blocked(ip):
        erreur = "Trop de demandes depuis votre connexion. Réessayez plus tard."
    elif not EMAIL_RE.match(email.strip()):
        erreur = "Adresse e-mail invalide."
    elif not consentement:
        erreur = "Merci d'accepter le traitement de vos coordonnées pour être recontacté."
    if erreur:
        return templates.TemplateResponse(request, "public/accueil.html", _ctx(envoye=False, erreur=erreur),
                                          status_code=400)
    demande_limiter.hit(ip)
    with session_scope(settings) as s:
        d = Demande(nom=nom.strip()[:200], entreprise=entreprise.strip()[:200], email=email.strip().lower()[:254],
                    domaine=domaine.strip().lower()[:253], message=message.strip()[:2000], ip=ip)
        s.add(d)
        s.flush()
        did = d.id
    Journal(settings.journal_file).write("demande_audit", demande=did, ip=ip)
    notify_admin(settings, f"demande d'audit gratuit : {entreprise.strip()[:80]}",
                 f"{nom} ({email}) demande un audit gratuit pour {domaine}.\n\n{message}\n\n"
                 f"{settings.base_url}/admin")
    return templates.TemplateResponse(request, "public/accueil.html", _ctx(envoye=True, erreur=None))


@router.get("/mentions-legales", response_class=HTMLResponse)
def legal(request: Request):
    return templates.TemplateResponse(request, "public/mentions.html", _ctx())


@router.get("/confidentialite", response_class=HTMLResponse)
def privacy(request: Request):
    return templates.TemplateResponse(request, "public/confidentialite.html",
                                      _ctx(retention=get_settings().retention_months))


@router.post("/stripe/webhook")
async def stripe_webhook(request: Request):
    settings = get_settings()
    payload = await request.body()
    try:
        event = facturation.verify_event(payload, request.headers.get("stripe-signature"))
    except Exception:  # noqa: BLE001
        Journal(settings.journal_file).write("stripe_signature_invalide", ip=client_ip(request))
        return JSONResponse({"erreur": "signature invalide"}, status_code=400)
    return {"resultat": facturation.handle_event(settings, event)}
