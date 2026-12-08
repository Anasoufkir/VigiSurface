from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from vigisurface.db import session_scope
from vigisurface.db.models import Client, Scan
from vigisurface.models import Finding, Mode, ScanResult, Service, Severity, Status

TOKEN = "jeton-de-test-0123456789"


@pytest.fixture
def client(settings, monkeypatch):
    monkeypatch.setenv("VS_WEB_TOKEN", TOKEN)
    from vigisurface.web import admin
    from vigisurface.web.app import app
    admin.login_limiter.clear()
    return TestClient(app, base_url="https://testserver")


def login(c, token=TOKEN):
    return c.post("/admin/connexion", data={"jeton": token}, follow_redirects=False)


def sample_result(scan_id="20261208-000000-abcdef"):
    return ScanResult(scan_id=scan_id, target="exemple.fr", mode=Mode.actif,
                      started_at=datetime.now(timezone.utc), grade="C", score=62,
                      services=[Service(ip="203.0.113.10", port=22, product="OpenSSH", version="8.9p1")],
                      findings=[Finding(category="Failles", severity=Severity.critique, title="OpenSSH : 2 failles",
                                        status=Status.vulnerable, cves=["CVE-2024-6387"], kev=True, epss=0.4,
                                        asset="203.0.113.10:22")])


def store_scan(settings, result, client_id=None, statut="terminé"):
    with session_scope(settings) as s:
        s.add(Scan(id=result.scan_id, cible=result.target, mode=result.mode.value, statut=statut,
                   client_id=client_id, note=result.grade, score=result.score,
                   resultat=result.model_dump(mode="json")))


def test_sante_et_entetes(client):
    r = client.get("/sante")
    assert r.json() == {"etat": "ok"}
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["strict-transport-security"]


def test_acces_protege(client):
    r = client.get("/admin", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/connexion"
    assert client.get("/admin/scans/x/rapport.pdf", follow_redirects=False).status_code == 303
    assert client.get("/admin/clients", follow_redirects=False).status_code == 303


def test_connexion(client):
    assert login(client, "mauvais").status_code == 401
    r = login(client)
    assert r.status_code == 303
    assert "httponly" in r.headers["set-cookie"].lower()
    assert client.get("/admin").status_code == 200


def test_blocage_force_brute(client):
    for _ in range(5):
        login(client, "x")
    assert login(client).status_code == 429


def test_origine_etrangere_refusee(client):
    login(client)
    r = client.post("/admin/clients", data={"nom": "X", "email": "x@x.fr"},
                    headers={"origin": "https://malveillant.example"})
    assert r.status_code == 403


def test_ip_admin_restreinte(client, monkeypatch):
    monkeypatch.setenv("VS_ADMIN_IPS", "198.51.100.0/24")
    assert client.get("/admin/connexion").status_code == 404


def test_autorisation_et_scan_refuse(client, settings):
    login(client)
    r = client.post("/admin/autorisations", data={"reference": "AUT-2026-009", "client": "Test",
                                                  "domaines": "exemple.fr", "ips": "203.0.113.10",
                                                  "debut": "2026-01-01", "fin": "2026-01-31"})
    assert "AUT-2026-009" in r.text and "expirée" in r.text and "non signée" not in r.text
    r = client.post("/admin/scans", data={"cible": "exemple.fr", "mode": "actif"})
    assert r.status_code == 200
    with session_scope(settings) as s:
        row = s.query(Scan).one()
        assert row.statut == "refusé" and "AUT-2026-009" in row.message
    r = client.post("/admin/autorisations/AUT-2026-009/supprimer")
    assert "révoquée" in r.text


def test_scan_cible_invalide(client):
    login(client)
    r = client.post("/admin/scans", data={"cible": "-iL /etc/passwd", "mode": "passif"})
    assert "cible invalide" in r.text


def test_chemin_invalide(client):
    login(client)
    assert client.get("/admin/scans/..%2f..%2fetc/rapport.pdf").status_code == 404


def test_page_detail(client, settings):
    r = sample_result()
    store_scan(settings, r)
    login(client)
    assert 'href="/admin/scans/20261208-000000-abcdef"' in client.get("/admin").text
    page = client.get(f"/admin/scans/{r.scan_id}").text
    assert "CVE-2024-6387" in page and "Exploitée (KEV)" in page and "OpenSSH 8.9p1" in page
    assert client.get("/admin/scans/inexistant").status_code == 404
    assert client.get(f"/admin/scans/{r.scan_id}/resultat.json").json()["grade"] == "C"


def test_client_cible_historique(client, settings):
    login(client)
    r = client.post("/admin/clients", data={"nom": "Exemple SARL", "email": "Dirigeant@Exemple.fr",
                                           "offre": "essentiel"}, follow_redirects=False)
    assert r.status_code == 303
    cid = int(r.headers["location"].rsplit("/", 1)[1])
    r = client.post(f"/admin/clients/{cid}/cibles", data={"valeur": "exemple.fr", "mode": "actif", "jour": "5",
                                                          "mensuel": "true"})
    assert r.status_code == 200
    store_scan(settings, sample_result(), client_id=cid)
    page = client.get(f"/admin/clients/{cid}").text
    assert "exemple.fr" in page and "mensuel, le 5" in page and "<svg" in page
    with session_scope(settings) as s:
        assert s.get(Client, cid).email == "dirigeant@exemple.fr"


def test_envoi_rapport_manuel(client, settings):
    store_scan(settings, sample_result())
    login(client)
    r = client.post("/admin/scans/20261208-000000-abcdef/envoyer", data={"destinataire": "dg@exemple.fr"})
    assert "Rapport envoyé" in r.text
    r = client.post("/admin/scans/20261208-000000-abcdef/envoyer", data={"destinataire": ""})
    assert "Envoi impossible" in r.text
    assert "dg@exemple.fr" in client.get("/admin").text


def test_arreter_et_relancer(client, settings):
    login(client)
    with session_scope(settings) as s:
        s.add(Scan(id="20261208-100000-aaaaaa", cible="exemple.fr", mode="passif", statut="en_cours"))
    page = client.get("/admin").text
    assert "/admin/scans/20261208-100000-aaaaaa/arreter" in page
    r = client.post("/admin/scans/20261208-100000-aaaaaa/arreter")
    assert "annulé" in r.text and "Relancer" in r.text
    with session_scope(settings) as s:
        assert s.get(Scan, "20261208-100000-aaaaaa").statut == "annulé"
    r = client.post("/admin/scans/20261208-100000-aaaaaa/relancer?retour=/admin/clients", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/clients"
    with session_scope(settings) as s:
        assert s.query(Scan).count() == 2
    r = client.post("/admin/scans/20261208-100000-aaaaaa/relancer?retour=https://evil.example", follow_redirects=False)
    assert r.headers["location"] == "/admin"


def test_mode_test_bandeau(client, monkeypatch):
    login(client)
    assert "MODE TEST" not in client.get("/admin").text
    monkeypatch.setenv("VS_MODE_TEST", "1")
    page = client.get("/admin").text
    assert "MODE TEST" in page and "sans autorisation" in page
