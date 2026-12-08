from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from vigisurface import scanner
from vigisurface.db import session_scope
from vigisurface.db.models import Cible, Client, Scan
from vigisurface.planning import aware, in_window, next_run, purge, schedule_due
from vigisurface.taches import execute_scan


def test_prochain_passage(settings):
    paris = ZoneInfo("Europe/Paris")
    after = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    assert next_run(settings, after, 5).astimezone(paris).date().isoformat() == "2027-01-05"
    assert next_run(settings, after, 10).astimezone(paris).date().isoformat() == "2026-12-10"
    assert next_run(settings, after, 31).astimezone(paris).day == 28


def test_fenetre(settings, monkeypatch):
    monkeypatch.setenv("VS_FENETRE_SCAN", "01:00-06:00")
    from vigisurface.config import get_settings
    s = get_settings()
    assert in_window(s, datetime(2026, 12, 8, 1, 30, tzinfo=timezone.utc))
    assert not in_window(s, datetime(2026, 12, 8, 14, 0, tzinfo=timezone.utc))
    monkeypatch.setenv("VS_FENETRE_SCAN", "22:00-05:00")
    s = get_settings()
    assert in_window(s, datetime(2026, 12, 8, 23, 30, tzinfo=timezone.utc))


def _client_with_target(settings, offre="essentiel", mode="passif"):
    with session_scope(settings) as s:
        c = Client(nom="Exemple", email="a@exemple.fr", offre=offre)
        s.add(c)
        s.flush()
        t = Cible(client_id=c.id, valeur="exemple.fr", mode=mode, jour=1,
                  prochain_scan=datetime.now(timezone.utc) - timedelta(minutes=1))
        s.add(t)
        s.flush()
        return c.id, t.id


def test_planification_mensuelle(settings, monkeypatch):
    monkeypatch.setattr(scanner, "_web_checks", lambda *a, **k: None)
    cid, tid = _client_with_target(settings)
    created = schedule_due(settings)
    assert len(created) == 1
    with session_scope(settings) as s:
        row = s.get(Scan, created[0])
        assert row.statut == "terminé" and row.origine == "planifié" and row.note
        assert row.resultat["target"] == "exemple.fr"
        assert aware(s.get(Cible, tid).prochain_scan) > datetime.now(timezone.utc)
    assert schedule_due(settings) == []


def test_pas_de_scan_sans_abonnement(settings):
    _client_with_target(settings, offre="audit")
    assert schedule_due(settings) == []


def test_scan_actif_refuse_sans_autorisation(settings):
    with session_scope(settings) as s:
        s.add(Scan(id="x-1", cible="exemple.fr", mode="actif", statut="en_attente"))
    assert execute_scan("x-1") == "refusé"
    assert execute_scan("x-1") == "ignoré"


def test_purge_rgpd(settings):
    old = datetime.now(timezone.utc) - timedelta(days=800)
    with session_scope(settings) as s:
        s.add(Scan(id="old-1", cible="exemple.fr", mode="passif", statut="terminé", cree_le=old))
        s.add(Scan(id="new-1", cible="exemple.fr", mode="passif", statut="terminé"))
    (settings.scans_dir / "old-1").mkdir(parents=True)
    assert purge(settings) == 1
    assert not (settings.scans_dir / "old-1").exists()
    with session_scope(settings) as s:
        assert s.get(Scan, "new-1") is not None


def test_annulation_pendant_le_scan(settings, monkeypatch):
    from vigisurface.taches import cancel_scan

    with session_scope(settings) as s:
        s.add(Scan(id="c-1", cible="exemple.fr", mode="passif", statut="en_attente"))

    def fake_run(*a, progress, **k):
        cancel_scan(settings, "c-1", "test")
        progress("Ports")
        raise AssertionError("le scan aurait dû s'arrêter")

    monkeypatch.setattr("vigisurface.taches.run_scan", fake_run)
    assert execute_scan("c-1") == "annulé"
    with session_scope(settings) as s:
        assert s.get(Scan, "c-1").statut == "annulé"
    assert not cancel_scan(settings, "c-1")
