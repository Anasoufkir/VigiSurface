import json
import time

import pytest
import stripe

from vigisurface import facturation
from vigisurface.db import session_scope
from vigisurface.db.models import Cible, Client


def client(**kw):
    base = dict(nom="X", email="x@x.fr", offre="essentiel", serveurs=0, statut="actif")
    base.update(kw)
    return Client(**base)


def test_lignes_offres():
    assert facturation.line_items(client()) == [("essentiel", "VigiSurface Essentiel", 3900, 1)]
    assert facturation.monthly_total(client(offre="complet", serveurs=5)) == 7900 + 2 * 1200
    assert facturation.monthly_total(client(offre="continu", serveurs=2)) == 11900
    assert facturation.line_items(client(offre="audit")) == []


def test_paliers_partenaire():
    esn = client(offre="partenaire")
    esn.clients_finaux = [client(niveau="essentiel", offre="final") for _ in range(9)]
    assert facturation.monthly_total(esn) == 9 * 2700
    esn.clients_finaux.append(client(niveau="complet", offre="final"))
    assert facturation.monthly_total(esn) == 9 * 2400 + 4800
    esn.clients_finaux.append(client(niveau="continu", offre="final", statut="resilie"))
    assert facturation.monthly_total(esn) == 9 * 2400 + 4800
    assert facturation.tier_prices(30)["essentiel"] == 2000


class FakeStripe:
    def __init__(self):
        self.calls = []
        outer = self

        class Products:
            def retrieve(self, pid):
                raise stripe.InvalidRequestError("absent", "id")

            def create(self, params):
                outer.calls.append(("product", params))

        class Sessions:
            def create(self, params):
                outer.calls.append(("checkout", params))
                return type("S", (), {"url": "https://checkout.stripe.test/s"})()

        class V1:
            products = Products()
            checkout = type("C", (), {"sessions": Sessions()})()

        self.v1 = V1()


def test_checkout(settings, monkeypatch):
    fake = FakeStripe()
    monkeypatch.setattr(facturation, "_stripe", lambda: fake)
    c = client(id=7, offre="audit", mois_offert=True, serveurs=4)
    assert facturation.checkout_url(settings, c, "complet", "annuel") == "https://checkout.stripe.test/s"
    params = next(p for k, p in fake.calls if k == "checkout")
    assert params["metadata"] == {"client_id": "7", "offre": "complet", "periodicite": "annuel"}
    assert [li["price_data"]["unit_amount"] for li in params["line_items"]] == [79000, 12000]
    assert params["line_items"][0]["price_data"]["recurring"] == {"interval": "year"}
    assert params["subscription_data"]["trial_period_days"] == 30
    with pytest.raises(facturation.BillingError):
        facturation.checkout_url(settings, client(id=8, partenaire_id=1, offre="final"), "essentiel")


def signed(payload: dict, secret: str) -> tuple[bytes, str]:
    body = json.dumps(payload).encode()
    ts = int(time.time())
    sig = stripe.WebhookSignature._compute_signature(f"{ts}.{body.decode()}", secret)
    return body, f"t={ts},v1={sig}"


@pytest.fixture
def hook(settings, monkeypatch):
    monkeypatch.setenv("VS_WEB_TOKEN", "jeton-de-test-0123456789")
    monkeypatch.setenv("VS_STRIPE_WEBHOOK_SECRET", "whsec_test")
    from fastapi.testclient import TestClient

    from vigisurface.web.app import app
    return TestClient(app, base_url="https://testserver")


def test_webhook(settings, hook):
    with session_scope(settings) as s:
        c = client(offre="audit")
        s.add(c)
        s.flush()
        s.add(Cible(client_id=c.id, valeur="exemple.fr", mode="actif", mensuel=True))
        cid = c.id
    event = {"id": "evt_1", "type": "checkout.session.completed", "data": {"object": {
        "mode": "subscription", "customer": "cus_1", "subscription": "sub_1",
        "metadata": {"client_id": str(cid), "offre": "essentiel", "periodicite": "mensuel"}}}}
    body, sig = signed(event, "whsec_test")
    assert hook.post("/stripe/webhook", content=body, headers={"stripe-signature": sig}).json() == \
        {"resultat": "abonnement activé"}
    assert hook.post("/stripe/webhook", content=body, headers={"stripe-signature": sig}).json() == \
        {"resultat": "déjà traité"}
    assert hook.post("/stripe/webhook", content=body, headers={"stripe-signature": "t=1,v1=faux"}).status_code == 400
    with session_scope(settings) as s:
        c = s.get(Client, cid)
        assert c.offre == "essentiel" and c.stripe_abonnement_id == "sub_1" and c.abonne
        assert c.cibles[0].prochain_scan is not None
    for i, (status, statut) in enumerate([("past_due", "suspendu"), ("active", "actif")]):
        ev = {"id": f"evt_u{i}", "type": "customer.subscription.updated",
              "data": {"object": {"id": "sub_1", "status": status}}}
        body, sig = signed(ev, "whsec_test")
        hook.post("/stripe/webhook", content=body, headers={"stripe-signature": sig})
        with session_scope(settings) as s:
            assert s.get(Client, cid).statut == statut
    ev = {"id": "evt_d", "type": "customer.subscription.deleted", "data": {"object": {"id": "sub_1",
                                                                                     "status": "canceled"}}}
    body, sig = signed(ev, "whsec_test")
    hook.post("/stripe/webhook", content=body, headers={"stripe-signature": sig})
    with session_scope(settings) as s:
        c = s.get(Client, cid)
        assert c.offre == "audit" and c.statut == "resilie" and not c.abonne
