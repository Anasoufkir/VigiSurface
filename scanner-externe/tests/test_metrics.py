from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from vigisurface.db import session_scope
from vigisurface.db.models import Cible, Client, Scan
from vigisurface.metrics import render


def test_metriques(settings, monkeypatch, tmp_path):
    backups = tmp_path / "sauvegardes"
    backups.mkdir()
    (backups / "vigisurface-20261208-0600.dump").write_bytes(b"x")
    monkeypatch.setenv("VS_SAUVEGARDES_DIR", str(backups))
    with session_scope(settings) as s:
        c = Client(nom="X", email="x@x.fr", offre="essentiel")
        s.add(c)
        s.flush()
        s.add(Cible(client_id=c.id, valeur="exemple.fr", prochain_scan=datetime.now(timezone.utc) - timedelta(days=3)))
        s.add(Scan(id="m1", cible="exemple.fr", mode="passif", statut="terminé", fin=datetime.now(timezone.utc)))
        s.add(Scan(id="m2", cible="exemple.fr", mode="passif", statut="erreur"))
    text = render(settings).decode()
    assert "vigisurface_base_ok 1.0" in text
    assert 'vigisurface_scans{statut="terminé"} 1.0' in text
    assert 'vigisurface_scans_24h{statut="erreur"} 1.0' in text
    assert "vigisurface_cibles_en_retard 1.0" in text
    assert 'vigisurface_clients{offre="essentiel",statut="actif"} 1.0' in text
    assert "vigisurface_file_attente -1.0" in text
    assert "vigisurface_sauvegarde_derniere_timestamp_seconds 0.0" not in text


def test_acces_metriques(settings, monkeypatch):
    monkeypatch.setenv("VS_WEB_TOKEN", "jeton-de-test-0123456789")
    monkeypatch.setenv("VS_METRICS_TOKEN", "metriques-0123456789")
    from vigisurface.web.app import app
    c = TestClient(app, base_url="https://testserver")
    assert c.get("/metrics").status_code == 401
    assert c.get("/metrics", headers={"authorization": "Bearer faux"}).status_code == 401
    r = c.get("/metrics", headers={"authorization": "Bearer metriques-0123456789"})
    assert r.status_code == 200 and "vigisurface_base_ok" in r.text
    monkeypatch.delenv("VS_METRICS_TOKEN")
    assert c.get("/metrics").status_code == 401
