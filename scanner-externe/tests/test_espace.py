import email
import re
from email import policy

import pytest
from fastapi.testclient import TestClient

from vigisurface.db import session_scope
from vigisurface.db.models import Client, Demande, Scan
from vigisurface.mail import outbox

from .test_web import TOKEN, sample_result


@pytest.fixture
def web(settings, monkeypatch):
    monkeypatch.setenv("VS_WEB_TOKEN", TOKEN)
    from vigisurface.web import espace, public
    from vigisurface.web.app import app
    espace.ip_limiter.clear()
    espace.email_limiter.clear()
    public.demande_limiter.clear()
    return TestClient(app, base_url="https://testserver")


def make_clients(settings):
    with session_scope(settings) as s:
        esn = Client(nom="ESN Ouest", email="esn@ouest.fr", offre="partenaire", marque="Ouest Sécurité")
        s.add(esn)
        s.flush()
        a = Client(nom="Client A", email="a@a.fr", offre="final", niveau="essentiel", partenaire_id=esn.id)
        b = Client(nom="Client B", email="b@b.fr", offre="essentiel")
        s.add_all([a, b])
        s.flush()
        for cid, sid in ((a.id, "20261201-000000-aaaaaa"), (b.id, "20261201-000000-bbbbbb")):
            r = sample_result(sid)
            s.add(Scan(id=sid, cible="exemple.fr", mode="actif", statut="terminé", client_id=cid, note="C",
                       score=62, constats=1, resultat=r.model_dump(mode="json")))
        return esn.id, a.id, b.id


def last_link(settings):
    msg = email.message_from_bytes(outbox(settings)[-1].read_bytes(), policy=policy.default)
    body = msg.get_body(("plain",)).get_content()
    return re.search(r"https://\S+/espace/lien/(\S+)", body).group(1)


def connect(web, settings, mail_addr):
    web.post("/espace/connexion", data={"email": mail_addr})
    token = last_link(settings)
    assert "Accéder" in web.get(f"/espace/lien/{token}").text
    r = web.post(f"/espace/lien/{token}", follow_redirects=False)
    assert r.status_code == 303 and "vs_client" in r.headers["set-cookie"]
    return token


def test_accueil_public(web):
    page = web.get("/").text
    assert "Chaque mois." in page and "39 € <small>HT / mois</small>" in page and "Partenaire" in page
    assert web.get("/mentions-legales").status_code == 200
    assert "24 mois" in web.get("/confidentialite").text


def test_demande_audit(web, settings):
    r = web.post("/audit-gratuit", data={"nom": "Jean", "entreprise": "PME", "email": "jean@pme.fr",
                                        "domaine": "pme.fr", "consentement": "1"})
    assert "demande est enregistrée" in r.text
    r = web.post("/audit-gratuit", data={"nom": "x", "entreprise": "x", "email": "pas-un-mail",
                                        "domaine": "x.fr", "consentement": "1"})
    assert r.status_code == 400
    web.post("/audit-gratuit", data={"nom": "bot", "entreprise": "bot", "email": "b@b.fr", "domaine": "b.fr",
                                    "consentement": "1", "site": "spam"})
    with session_scope(settings) as s:
        assert [d.email for d in s.query(Demande)] == ["jean@pme.fr"]


def test_lien_magique(web, settings):
    _, _, b = make_clients(settings)
    assert web.get("/espace", follow_redirects=False).headers["location"] == "/espace/connexion"
    r = web.post("/espace/connexion", data={"email": "inconnu@x.fr"})
    assert "Si cette adresse correspond" in r.text and outbox(settings) == []
    token = connect(web, settings, "B@b.fr")
    page = web.get("/espace").text
    assert "Client B" in page and "20261201-000000-bbbbbb" in page
    assert web.post(f"/espace/lien/{token}").status_code == 400  # usage unique


def test_cloisonnement(web, settings):
    make_clients(settings)
    connect(web, settings, "b@b.fr")
    assert web.get("/espace/scans/20261201-000000-bbbbbb").status_code == 200
    assert web.get("/espace/scans/20261201-000000-aaaaaa").status_code == 404
    assert web.get("/espace/scans/20261201-000000-aaaaaa/rapport.pdf").status_code == 404
    assert web.get("/admin", follow_redirects=False).status_code == 303


def test_cookie_falsifie(web, settings):
    make_clients(settings)
    web.cookies.set("vs_client", "1.9999999999.abc")
    assert web.get("/espace", follow_redirects=False).status_code == 303


def test_partenaire(web, settings):
    esn, a, _ = make_clients(settings)
    connect(web, settings, "esn@ouest.fr")
    page = web.get("/espace").text
    assert "Client A" in page and "27 € HT / mois" in page
    assert web.get("/espace/scans/20261201-000000-aaaaaa").status_code == 200
    assert web.get("/espace/scans/20261201-000000-bbbbbb").status_code == 404
    web.post("/espace/clients", data={"nom": "Client C", "niveau": "complet"})
    page = web.get("/espace").text
    assert "Client C" in page and "82 € HT / mois" in page
    assert "Client A" in web.get(f"/espace/clients/{a}").text
    auto = web.get(f"/espace/autorisation?client_id={a}").text
    assert "Client A" in auto and "198.51.100.7" in auto and "pour le compte de ESN Ouest" in auto


def test_abonnement_sans_stripe(web, settings, monkeypatch):
    monkeypatch.delenv("VS_STRIPE_SECRET_KEY", raising=False)
    make_clients(settings)
    connect(web, settings, "b@b.fr")
    assert "pas encore ouvert" in web.get("/espace/abonnement").text
    r = web.post("/espace/abonnement", data={"offre": "essentiel", "periodicite": "mensuel"})
    assert r.status_code == 400 and "non configuré" in r.text
