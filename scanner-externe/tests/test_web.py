import pytest
from fastapi.testclient import TestClient

TOKEN = "jeton-de-test-0123456789"


@pytest.fixture
def client(settings, monkeypatch):
    monkeypatch.setenv("VS_WEB_TOKEN", TOKEN)
    from vigisurface.web import app as webapp
    webapp._failures.clear()
    return TestClient(webapp.app, base_url="https://testserver")


def login(c, token=TOKEN):
    return c.post("/connexion", data={"jeton": token}, follow_redirects=False)


def test_sante_et_entetes(client):
    r = client.get("/sante")
    assert r.json() == {"etat": "ok"}
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["strict-transport-security"]


def test_acces_protege(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/connexion"
    assert client.get("/scans/x/rapport.pdf", follow_redirects=False).status_code == 303


def test_connexion(client):
    assert login(client, "mauvais").status_code == 401
    r = login(client)
    assert r.status_code == 303
    assert "httponly" in r.headers["set-cookie"].lower()
    assert client.get("/").status_code == 200


def test_blocage_force_brute(client):
    for _ in range(5):
        login(client, "x")
    assert login(client).status_code == 429


def test_ajout_autorisation_et_scan_refuse(client, settings):
    login(client)
    r = client.post("/autorisations", data={"reference": "AUT-2026-009", "client": "Test",
                                            "domaines": "exemple.fr", "ips": "203.0.113.10",
                                            "debut": "2026-01-01", "fin": "2026-01-31"})
    assert "AUT-2026-009" in r.text and "inactive" in r.text
    r = client.post("/scans", data={"cible": "exemple.fr", "mode": "actif"})
    assert r.status_code == 200
    import time
    from vigisurface.web import app as webapp
    for _ in range(50):
        jobs = [j for j in webapp._jobs.values() if j["cible"] == "exemple.fr"]
        if jobs and jobs[-1]["etat"] != "en cours":
            break
        time.sleep(0.1)
    assert jobs[-1]["etat"] == "refusé"


def test_chemin_invalide(client):
    login(client)
    assert client.get("/scans/..%2f..%2fetc/rapport.pdf").status_code == 404
