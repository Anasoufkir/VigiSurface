from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from sqlalchemy import select

from .config import Settings
from .db import session_scope
from .db.models import Cible, Client, EvenementStripe
from .journal import Journal

CURRENCY = "eur"
SERVEURS_INCLUS = 3
ANNUAL_MONTHS = 10  # annuel : 2 mois offerts


@dataclass(frozen=True)
class Offre:
    code: str
    nom: str
    prix: int  # centimes HT par mois
    serveur: int = 0  # centimes HT par serveur au-delà des serveurs inclus
    resume: str = ""
    points: list[str] = field(default_factory=list)


OFFRES: dict[str, Offre] = {o.code: o for o in [
    Offre("audit", "Audit gratuit", 0, resume="Pour voir ce qu'un attaquant voit, une fois.",
          points=["1 scan externe", "Rapport dirigeant", "Appel de 15 min pour l'expliquer"]),
    Offre("essentiel", "Essentiel", 3900, resume="La surveillance mensuelle de votre exposition.",
          points=["Scan externe mensuel (1 domaine, 5 IP)", "Rapport dirigeant chaque mois",
                  "Alertes critiques par e-mail", "Historique et évolution de la note"]),
    Offre("complet", "Complet", 7900, 1200, resume="L'extérieur et l'intérieur de vos serveurs.",
          points=["Tout Essentiel", "Analyse interne des paquets (apt et hors apt)",
                  f"{SERVEURS_INCLUS} serveurs inclus, 12 € par serveur en plus",
                  "SSH ponctuel en lecture seule ou script fourni"]),
    Offre("continu", "Continu", 11900, 1900, resume="Une surveillance au plus près.",
          points=["Tout Complet", "Agent en lecture seule", "Alerte dans l'heure",
                  f"{SERVEURS_INCLUS} serveurs inclus, 19 € par serveur en plus"]),
]}
PAYANTES = ("essentiel", "complet", "continu")
NIVEAUX = ("essentiel", "complet", "continu")
PALIERS_PARTENAIRE = [
    (1, 9, {"essentiel": 2700, "complet": 5500, "continu": 8300}),
    (10, 29, {"essentiel": 2400, "complet": 4800, "continu": 7200}),
    (30, None, {"essentiel": 2000, "complet": 4000, "continu": 6000}),
]


class BillingError(Exception):
    pass


def euros(cents: int) -> str:
    return f"{cents / 100:.0f} €" if cents % 100 == 0 else f"{cents / 100:.2f} €".replace(".", ",")


def tier_prices(total: int) -> dict[str, int]:
    for low, high, prices in PALIERS_PARTENAIRE:
        if total >= low and (high is None or total <= high):
            return prices
    return PALIERS_PARTENAIRE[0][2]


def active_finals(client: Client) -> list[Client]:
    return [f for f in client.clients_finaux if f.statut == "actif"]


def line_items(client: Client, offre: str | None = None) -> list[tuple[str, str, int, int]]:
    """Lignes mensuelles HT : (code produit, libellé, prix unitaire en centimes, quantité)."""
    offre = offre or client.offre
    if offre == "partenaire":
        finals = active_finals(client)
        prices = tier_prices(len(finals))
        out = []
        for niveau in NIVEAUX:
            n = sum(1 for f in finals if f.niveau == niveau)
            if n:
                out.append((f"partenaire-{niveau}", f"Partenaire ESN – client final {OFFRES[niveau].nom}",
                            prices[niveau], n))
        return out
    if offre not in PAYANTES:
        return []
    o = OFFRES[offre]
    items = [(offre, f"VigiSurface {o.nom}", o.prix, 1)]
    extra = max(0, client.serveurs - SERVEURS_INCLUS)
    if o.serveur and extra:
        items.append((f"serveur-{offre}", f"Serveur supplémentaire ({o.nom})", o.serveur, extra))
    return items


def monthly_total(client: Client, offre: str | None = None) -> int:
    return sum(p * q for _, _, p, q in line_items(client, offre))


def _stripe():
    key = os.environ.get("VS_STRIPE_SECRET_KEY", "").strip()
    if not key:
        raise BillingError("paiement en ligne non configuré (VS_STRIPE_SECRET_KEY)")
    import stripe

    return stripe.StripeClient(key)


def configured() -> bool:
    return bool(os.environ.get("VS_STRIPE_SECRET_KEY", "").strip())


def _product(sc, code: str, label: str) -> str:
    import stripe

    pid = f"vigisurface-{code}"
    try:
        sc.v1.products.retrieve(pid)
    except stripe.InvalidRequestError:
        sc.v1.products.create(params={"id": pid, "name": label})
    return pid


def _price_data(sc, code: str, label: str, unit: int, periodicite: str) -> dict:
    annual = periodicite == "annuel"
    return {"currency": CURRENCY, "product": _product(sc, code, label),
            "unit_amount": unit * ANNUAL_MONTHS if annual else unit,
            "recurring": {"interval": "year" if annual else "month"}}


def checkout_url(settings: Settings, client: Client, offre: str, periodicite: str = "mensuel") -> str:
    if periodicite not in ("mensuel", "annuel"):
        raise BillingError("périodicité invalide")
    if client.partenaire_id:
        raise BillingError("client final : la facturation passe par l'ESN partenaire")
    if offre == "partenaire" and not client.est_partenaire:
        raise BillingError("offre réservée aux ESN partenaires")
    items = line_items(client, offre)
    if not items:
        raise BillingError("aucun élément à facturer (partenaire : ajoutez d'abord un client final)")
    if client.stripe_abonnement_id and client.abonnement_statut in ("active", "trialing", "past_due"):
        raise BillingError("un abonnement est déjà en cours : utilisez « Gérer ma facturation »")
    sc = _stripe()
    meta = {"client_id": str(client.id), "offre": offre, "periodicite": periodicite}
    params: dict = {
        "mode": "subscription",
        "line_items": [{"price_data": _price_data(sc, code, label, unit, periodicite), "quantity": qty}
                       for code, label, unit, qty in items],
        "success_url": f"{settings.base_url}/espace/abonnement?paiement=ok",
        "cancel_url": f"{settings.base_url}/espace/abonnement?paiement=annule",
        "client_reference_id": str(client.id),
        "metadata": meta,
        "subscription_data": {"metadata": meta},
        "billing_address_collection": "required",
        "tax_id_collection": {"enabled": True},
        "locale": "fr",
    }
    if client.stripe_customer_id:
        params["customer"] = client.stripe_customer_id
    else:
        params["customer_email"] = client.email
    if client.mois_offert:
        params["subscription_data"]["trial_period_days"] = 30
    session = sc.v1.checkout.sessions.create(params=params)
    return session.url


def portal_url(settings: Settings, client: Client) -> str:
    if not client.stripe_customer_id:
        raise BillingError("aucun compte de facturation")
    sc = _stripe()
    return sc.v1.billing_portal.sessions.create(params={
        "customer": client.stripe_customer_id, "return_url": f"{settings.base_url}/espace/abonnement"}).url


def sync_subscription(settings: Settings, client: Client) -> bool:
    """Ajuste l'abonnement Stripe (serveurs, clients finaux ESN). Proratisé par Stripe."""
    if not client.stripe_abonnement_id or not configured():
        return False
    sc = _stripe()
    wanted = line_items(client)
    if not wanted:
        return False
    sub = sc.v1.subscriptions.retrieve(client.stripe_abonnement_id)
    current = sub["items"]["data"]
    annual = current[0]["price"]["recurring"]["interval"] == "year"
    factor = ANNUAL_MONTHS if annual else 1
    have = sorted((it["price"]["product"], it["price"]["unit_amount"], it["quantity"]) for it in current)
    if have == sorted((f"vigisurface-{code}", unit * factor, qty) for code, _, unit, qty in wanted):
        return False
    items: list[dict] = [{"id": it["id"], "deleted": True} for it in current]
    for code, label, unit, qty in wanted:
        items.append({"price_data": _price_data(sc, code, label, unit, "annuel" if annual else "mensuel"),
                      "quantity": qty})
    sc.v1.subscriptions.update(client.stripe_abonnement_id, params={
        "items": items, "proration_behavior": "create_prorations"})
    Journal(settings.journal_file).write("facturation_synchronisee", client=client.id,
                                         montant_mensuel=monthly_total(client))
    return True


def verify_event(payload: bytes, signature: str | None) -> dict:
    secret = os.environ.get("VS_STRIPE_WEBHOOK_SECRET", "").strip()
    if not secret:
        raise BillingError("VS_STRIPE_WEBHOOK_SECRET manquant")
    import stripe

    stripe.Webhook.construct_event(payload, signature or "", secret)
    return json.loads(payload)


ACTIVE = ("active", "trialing")
SUSPENDED = ("past_due", "unpaid", "incomplete_expired", "paused")


def handle_event(settings: Settings, event: dict) -> str:
    from .planning import activate_schedule

    etype, obj = event["type"], event["data"]["object"]
    journal = Journal(settings.journal_file)
    with session_scope(settings) as s:
        if s.get(EvenementStripe, event["id"]):
            return "déjà traité"
        s.add(EvenementStripe(id=event["id"], type=etype[:60]))
        if etype == "checkout.session.completed" and obj.get("mode") == "subscription":
            meta = obj.get("metadata") or {}
            client = s.get(Client, int(meta.get("client_id", 0) or 0))
            if client is None:
                return "client inconnu"
            client.offre = meta.get("offre", client.offre)
            client.periodicite = meta.get("periodicite", "mensuel")
            client.stripe_customer_id = obj.get("customer")
            client.stripe_abonnement_id = obj.get("subscription")
            client.abonnement_statut, client.statut = "active", "actif"
            targets = [c for f in [client, *client.clients_finaux] for c in f.cibles]
            for c in s.scalars(select(Cible).where(Cible.id.in_([t.id for t in targets]))):
                if c.mensuel and c.prochain_scan is None:
                    activate_schedule(settings, c)
            journal.write("abonnement_active", client=client.id, offre=client.offre, periodicite=client.periodicite)
            return "abonnement activé"
        if etype in ("customer.subscription.updated", "customer.subscription.deleted"):
            client = s.scalar(select(Client).where(Client.stripe_abonnement_id == obj.get("id")))
            if client is None:
                return "abonnement inconnu"
            status = obj.get("status", "")
            client.abonnement_statut = status[:20]
            if etype.endswith("deleted") or status == "canceled":
                client.statut = "resilie"
                if not client.est_partenaire:
                    client.offre = "audit"
                client.stripe_abonnement_id = None
            elif status in ACTIVE:
                client.statut = "actif"
            elif status in SUSPENDED:
                client.statut = "suspendu"
            journal.write("abonnement_statut", client=client.id, statut=status)
            return f"statut {status}"
        if etype == "invoice.payment_failed":
            client = s.scalar(select(Client).where(Client.stripe_customer_id == obj.get("customer")))
            journal.write("paiement_echec", client=client.id if client else None)
            from .alertes import notify_admin

            notify_admin(settings, "échec de paiement",
                         f"Paiement refusé pour {client.nom if client else obj.get('customer')} "
                         f"(facture {obj.get('id')}). Stripe relance automatiquement.")
            return "échec de paiement signalé"
    return "ignoré"

