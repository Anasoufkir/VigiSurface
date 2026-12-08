from __future__ import annotations

import os
import re

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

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
DOMAINE_RE = re.compile(r"^[a-z0-9.:\-/, ]{0,253}$", re.I)

# Contenu des pages d'offre. Prix : facturation.py (source unique).
PAGES: dict[str, dict] = {
    "audit": {
        "titre": "Audit gratuit",
        "accroche": "Découvrez en 48 h ce que vos serveurs montrent à un attaquant.",
        "pour": ["Vous ne savez pas exactement ce qui est exposé sur Internet",
                 "Vous voulez un avis extérieur avant de vous engager",
                 "Votre prestataire vous dit que « tout va bien » et vous voulez le vérifier"],
        "inclus": ["1 analyse externe non intrusive (1 domaine, jusqu'à 5 adresses IP)",
                   "Rapport de 2 pages pour le dirigeant, note de A à F",
                   "Annexe technique pour votre prestataire",
                   "Appel de 15 minutes pour expliquer les résultats",
                   "Aucun engagement, aucune carte bancaire"],
        "deroule": ["Vous remplissez le formulaire ci-dessous",
                    "Je vous envoie l'autorisation d'analyse à signer",
                    "Analyse et rapport sous 48 h ouvrées après la signature",
                    "Appel de 15 minutes pour passer en revue les priorités"],
        "cta": "Demander mon audit gratuit",
        "action": "demande",
    },
    "essentiel": {
        "titre": "Essentiel",
        "accroche": "La surveillance mensuelle de votre exposition Internet, sans rien installer.",
        "pour": ["PME de 10 à 250 salariés avec un site, une messagerie ou des serveurs exposés",
                 "Entités et sous-traitants concernés par NIS2 qui doivent prouver un suivi régulier",
                 "Dirigeants qui veulent un indicateur simple et suivi dans le temps"],
        "inclus": ["Analyse externe chaque mois (1 domaine, 5 adresses IP)",
                   "Rapport dirigeant de 2 pages chaque mois",
                   "Alerte par e-mail dès qu'un point critique apparaît",
                   "Historique et évolution de la note dans votre espace client",
                   "Failles connues exploitées (catalogue KEV de la CISA) traitées en priorité"],
        "deroule": ["Vous demandez à démarrer avec le formulaire ci-dessous",
                    "Vous signez l'autorisation d'analyse (domaines et IP)",
                    "Vous recevez un lien vers votre espace client et réglez par carte (Stripe)",
                    "Première analyse sous 48 h, puis chaque mois"],
        "cta": "Démarrer avec Essentiel",
        "action": "souscription",
        "note": "Premier mois offert aux 5 premiers clients. Sans engagement : résiliable à tout moment depuis l'espace client.",
    },
    "complet": {
        "titre": "Complet",
        "accroche": "L'extérieur et l'intérieur de vos serveurs : les failles que l'analyse externe ne voit pas.",
        "pour": ["Serveurs Linux (Debian, Ubuntu) dont les paquets doivent être suivis",
                 "Applications installées hors gestionnaire de paquets (/opt, /usr/local, Python)",
                 "Entreprises qui veulent un état complet avant un audit ou un client exigeant"],
        "inclus": ["Tout ce que contient Essentiel",
                   "Analyse interne des paquets (apt et hors apt) : Trivy, Syft + Grype, pip-audit",
                   f"{facturation.SERVEURS_INCLUS} serveurs inclus, 12 € HT par serveur supplémentaire",
                   "Accès SSH ponctuel en lecture seule, ou script fourni que vous lancez vous-même",
                   "Rétroportages Debian/Ubuntu vérifiés : pas de fausse alerte « Vulnérable »"],
        "deroule": ["Vous décrivez vos serveurs dans le formulaire ci-dessous",
                    "Échange de 15 minutes pour choisir le mode d'accès (SSH lecture seule ou script)",
                    "Devis et autorisation signée",
                    "Première analyse complète, puis suivi mensuel"],
        "cta": "Demander un devis Complet",
        "action": "devis",
        "note": "Mise en place sur demande : chaque environnement est vérifié avec vous avant la première analyse interne.",
    },
    "continu": {
        "titre": "Continu",
        "accroche": "Une surveillance au plus près, avec alerte dans l'heure.",
        "pour": ["Serveurs critiques pour l'activité (production, e-commerce, données clients)",
                 "Équipes qui doivent réagir vite à une faille exploitée",
                 "Infogéreurs qui veulent un suivi permanent pour leurs clients sensibles"],
        "inclus": ["Tout ce que contient Complet",
                   "Agent en lecture seule sur vos serveurs (aucune modification, aucun accès entrant)",
                   "Alerte dans l'heure quand une faille exploitée touche un de vos logiciels",
                   f"{facturation.SERVEURS_INCLUS} serveurs inclus, 19 € HT par serveur supplémentaire"],
        "deroule": ["Vous décrivez vos serveurs dans le formulaire ci-dessous",
                    "Échange de 15 minutes pour valider le besoin et le périmètre",
                    "Devis, autorisation signée, installation de l'agent avec votre équipe",
                    "Surveillance continue et rapport mensuel"],
        "cta": "Demander un devis Continu",
        "action": "devis",
        "note": "Offre mise en place sur demande, après validation de votre environnement.",
    },
    "partenaire": {
        "titre": "Partenaire ESN",
        "accroche": "Proposez la surveillance d'exposition à vos clients, à votre marque.",
        "pour": ["ESN, infogéreurs, intégrateurs et hébergeurs",
                 "Prestataires qui veulent un service récurrent sans développer d'outil",
                 "Équipes qui doivent rendre compte de la sécurité à plusieurs clients"],
        "inclus": ["Rapports et alertes à votre marque (marque blanche)",
                   "Tous vos clients dans un seul espace, chacun avec son niveau",
                   "Prix dégressifs selon le nombre de clients finaux",
                   "Facturation unique pour l'ensemble de vos clients",
                   "Contact direct pour les questions techniques"],
        "deroule": ["Vous remplissez le formulaire ci-dessous",
                    "Appel de 30 minutes pour présenter le fonctionnement",
                    "Audit gratuit sur un de vos clients pour juger sur pièce",
                    "Ouverture de votre espace partenaire"],
        "cta": "Devenir partenaire",
        "action": "devis",
    },
}
ORDRE = ("audit", "essentiel", "complet", "continu", "partenaire")
MERCI = {
    "demande": "Je vous recontacte sous 48 h ouvrées avec l'autorisation d'analyse à signer.",
    "souscription": "Je vous envoie sous 48 h ouvrées l'autorisation à signer, puis le lien vers votre espace client pour régler l'abonnement.",
    "devis": "Je vous recontacte sous 48 h ouvrées pour un échange de 15 minutes et un devis.",
}
FAQ = [
    ("Est-ce un test d'intrusion ?",
     "Non. VigiSurface observe uniquement ce qui est visible depuis Internet, comme le ferait un attaquant "
     "en repérage : aucune exploitation, aucun mot de passe testé, débit limité."),
    ("Faut-il installer quelque chose ?",
     "Non pour l'audit gratuit et Essentiel. L'offre Complet utilise un accès SSH ponctuel en lecture seule ou "
     "un script que vous lancez. Seule l'offre Continu utilise un agent, en lecture seule."),
    ("Pourquoi une autorisation signée ?",
     "Analyser un serveur sans l'accord de son propriétaire est interdit. L'autorisation liste vos domaines et "
     "adresses IP : rien d'autre n'est analysé, et chaque analyse est journalisée."),
    ("Les failles signalées sont-elles fiables ?",
     "Une faille est notée « Vulnérable » seulement quand la version exacte est concernée. Les versions corrigées "
     "par Debian ou Ubuntu sans changer de numéro sont signalées « À vérifier », sans effet sur la note."),
    ("Comment se passe le paiement ?",
     "Par carte via Stripe, depuis votre espace client, après la signature de l'autorisation. Mensuel ou annuel "
     "(2 mois offerts), résiliable à tout moment. Aucune donnée de carte n'est conservée par VigiSurface."),
    ("Que deviennent mes données ?",
     "Elles sont hébergées chez OVH et supprimées au bout de 24 mois au plus. Elles ne servent qu'à "
     "produire vos rapports."),
]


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
    ctx = {"offres": [facturation.OFFRES[c] for c in ORDRE if c in facturation.OFFRES], "euros": facturation.euros,
           "paliers": facturation.PALIERS_PARTENAIRE, "editeur": editor(), "pages": PAGES, "ordre": ORDRE,
           "annuel": facturation.ANNUAL_MONTHS, "faq": FAQ, "form": {}, "erreur": None, "choix": "audit"}
    ctx.update(kw)
    return ctx


def _render(request: Request, name: str, status_code: int = 200, **kw):
    return templates.TemplateResponse(request, name, _ctx(**kw), status_code=status_code)


@router.get("/", response_class=HTMLResponse)
def home(request: Request):
    return _render(request, "public/accueil.html")


@router.get("/offres", response_class=HTMLResponse)
def offers(request: Request):
    return _render(request, "public/offres.html")


@router.get("/offres/{code}", response_class=HTMLResponse)
def offer_page(request: Request, code: str):
    if code not in PAGES:
        raise HTTPException(404)
    return _render(request, "public/offre.html", code=code, page=PAGES[code], choix=code,
                   offre=facturation.OFFRES.get(code))


@router.get("/contact", response_class=HTMLResponse)
def contact(request: Request, offre: str = "audit"):
    return _render(request, "public/contact.html", choix=offre if offre in PAGES else "audit")


@router.get("/merci", response_class=HTMLResponse)
def thanks(request: Request, offre: str = "audit"):
    code = offre if offre in PAGES else "audit"
    return _render(request, "public/merci.html", code=code, page=PAGES[code], suite=MERCI[PAGES[code]["action"]])


@router.post("/demande", response_class=HTMLResponse)
@router.post("/audit-gratuit", response_class=HTMLResponse)
def submit(request: Request, nom: str = Form(...), entreprise: str = Form(...), email: str = Form(...),
           domaine: str = Form(""), offre: str = Form("audit"), telephone: str = Form(""),
           clients: str = Form(""), serveurs: str = Form(""), message: str = Form(""),
           consentement: str = Form(""), site: str = Form(""), origine: str = Form("")):
    settings = get_settings()
    ip = client_ip(request)
    offre = offre if offre in PAGES else "audit"
    if site:  # champ piège invisible
        return RedirectResponse(f"/merci?offre={offre}", status_code=303)
    form = {"nom": nom, "entreprise": entreprise, "email": email, "domaine": domaine, "telephone": telephone,
            "clients": clients, "serveurs": serveurs, "message": message}
    erreur = None
    if demande_limiter.blocked(ip):
        erreur = "Trop de demandes depuis votre connexion. Réessayez plus tard."
    elif not nom.strip() or not entreprise.strip():
        erreur = "Merci d'indiquer votre nom et votre entreprise."
    elif not EMAIL_RE.match(email.strip()):
        erreur = "Adresse e-mail invalide."
    elif offre != "partenaire" and not domaine.strip():
        erreur = "Merci d'indiquer le domaine à analyser."
    elif not DOMAINE_RE.match(domaine.strip()):
        erreur = "Domaine invalide : indiquez par exemple exemple.fr."
    elif not consentement:
        erreur = "Merci d'accepter le traitement de vos coordonnées pour être recontacté."
    if erreur:
        tpl = "public/offre.html" if origine == "offre" else "public/contact.html"
        return _render(request, tpl, status_code=400, erreur=erreur, form=form, choix=offre, code=offre,
                       page=PAGES[offre], offre=facturation.OFFRES.get(offre))
    demande_limiter.hit(ip)
    details = []
    if clients.strip():
        details.append(f"Clients finaux : {clients.strip()[:20]}")
    if serveurs.strip():
        details.append(f"Serveurs : {serveurs.strip()[:20]}")
    texte = "\n".join([*details, message.strip()]).strip()[:2000]
    with session_scope(settings) as s:
        d = Demande(nom=nom.strip()[:200], entreprise=entreprise.strip()[:200], email=email.strip().lower()[:254],
                    domaine=domaine.strip().lower()[:253], offre=offre, telephone=telephone.strip()[:40],
                    message=texte, ip=ip)
        s.add(d)
        s.flush()
        did = d.id
    Journal(settings.journal_file).write("demande_site", demande=did, offre=offre, ip=ip)
    titre = PAGES[offre]["titre"]
    notify_admin(settings, f"demande {titre} : {entreprise.strip()[:80]}",
                 f"{nom} ({email}{', ' + telephone.strip() if telephone.strip() else ''}) "
                 f"demande « {titre} » pour {domaine or '-'}.\n\n{texte}\n\n{settings.base_url}/admin")
    return RedirectResponse(f"/merci?offre={offre}", status_code=303)


@router.get("/mentions-legales", response_class=HTMLResponse)
def legal(request: Request):
    return _render(request, "public/mentions.html")


@router.get("/confidentialite", response_class=HTMLResponse)
def privacy(request: Request):
    return _render(request, "public/confidentialite.html", retention=get_settings().retention_months)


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


@router.get("/desabonnement/{token}", response_class=HTMLResponse)
def unsubscribe_page(request: Request, token: str):
    from .. import mail
    from ..db.models import Client

    cid = mail.verify_unsubscribe(token[:120])
    if cid is None:
        raise HTTPException(404)
    with session_scope() as s:
        c = s.get(Client, cid)
        if c is None:
            raise HTTPException(404)
        return _render(request, "public/desabonnement.html", token=token[:120], c=c, fait=None)


@router.post("/desabonnement/{token}", response_class=HTMLResponse)
async def unsubscribe(request: Request, token: str):
    """Formulaire de la page, ou désabonnement en un clic (RFC 8058, en-tête List-Unsubscribe-Post)."""
    from .. import mail
    from ..db.models import Client

    cid = mail.verify_unsubscribe(token[:120])
    if cid is None:
        raise HTTPException(404)
    form = await request.form()
    choix = str(form.get("choix", "tout"))
    if choix not in ("rapports", "alertes", "tout", "reactiver"):
        raise HTTPException(400)
    with session_scope() as s:
        c = s.get(Client, cid)
        if c is None:
            raise HTTPException(404)
        if choix == "reactiver":
            c.rapports_email, c.alertes = True, True
        else:
            if choix in ("rapports", "tout"):
                c.rapports_email = False
            if choix in ("alertes", "tout"):
                c.alertes = False
        Journal(get_settings().journal_file).write("desabonnement", client=cid, choix=choix, ip=client_ip(request))
        return _render(request, "public/desabonnement.html", token=token[:120], c=c, fait=choix)
