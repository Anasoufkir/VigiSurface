import email
from email import policy
from datetime import date, datetime, timedelta, timezone

from vigisurface import alertes
from vigisurface.authz import Authorization, DbAuthorizationStore
from vigisurface.db import session_scope
from vigisurface.db.models import Alerte, Client, Envoi, Scan
from vigisurface.mail import outbox
from vigisurface.models import Finding, Mode, ScanResult, Severity, Status


def result(scan_id, grade="B", score=80, findings=()):
    return ScanResult(scan_id=scan_id, target="exemple.fr", mode=Mode.actif,
                      started_at=datetime.now(timezone.utc), grade=grade, score=score, findings=list(findings))


KEV = Finding(category="Failles", severity=Severity.critique, title="OpenSSH : 1 faille", status=Status.vulnerable,
              cves=["CVE-2024-6387"], kev=True, asset="203.0.113.10:22", recommendation="Mettre à jour OpenSSH.")
DOUTE = Finding(category="Failles", severity=Severity.critique, title="Apache : non confirmé",
                status=Status.non_confirme, cves=["CVE-2021-41773"], asset="203.0.113.10:80")
HEADER = Finding(category="Site web", severity=Severity.basse, title="En-tête HSTS absent")


def test_detection():
    prev = result("a", findings=[HEADER])
    cur = result("b", grade="E", score=40, findings=[HEADER, KEV, DOUTE])
    assert alertes.new_critical(prev, cur) == [KEV]
    assert alertes.new_critical(cur, result("c", findings=[KEV])) == []
    assert alertes.grade_drop(prev, cur)
    assert not alertes.grade_drop(prev, result("d", grade="C"))
    assert not alertes.grade_drop(None, cur)


def _setup(settings, offre="essentiel", origine="planifié", partenaire=False):
    with session_scope(settings) as s:
        p = None
        if partenaire:
            p = Client(nom="ESN", email="esn@partenaire.fr", offre="partenaire", marque="ESN Sécu")
            s.add(p)
            s.flush()
        c = Client(nom="Exemple", email="dg@exemple.fr", offre="final" if p else offre,
                   partenaire_id=p.id if p else None)
        s.add(c)
        s.flush()
        old = datetime.now(timezone.utc) - timedelta(days=30)
        s.add(Scan(id="s1", cible="exemple.fr", mode="actif", statut="terminé", client_id=c.id, cree_le=old,
                   note="B", score=80, resultat=result("s1", findings=[HEADER]).model_dump(mode="json")))
        s.add(Scan(id="s2", cible="exemple.fr", mode="actif", statut="terminé", client_id=c.id, origine=origine,
                   marque=c.marque_rapport if p is None else "ESN Sécu", note="E", score=40,
                   resultat=result("s2", "E", 40, [HEADER, KEV, DOUTE]).model_dump(mode="json")))
        return c.id


def test_alerte_et_rapport_envoyes(settings):
    _setup(settings)
    ids = alertes.process_scan(settings, "s2")
    assert len(ids) == 2
    with session_scope(settings) as s:
        assert {a.gravite for a in s.query(Alerte)} == {"critique", "note"}
        assert all(a.envoyee_le for a in s.query(Alerte))
        assert sorted(e.type for e in s.query(Envoi)) == ["alerte", "rapport"]
    msgs = [email.message_from_bytes(p.read_bytes(), policy=policy.default) for p in outbox(settings)]
    assert all(m["To"] == "dg@exemple.fr" for m in msgs)
    rapport = next(m for m in msgs if "Rapport" in m["Subject"])
    assert any(part.get_filename() and part.get_filename().endswith(".pdf") for part in rapport.walk())


def test_pas_d_alerte_audit_gratuit(settings):
    _setup(settings, offre="audit", origine="manuel")
    assert alertes.process_scan(settings, "s2") == []
    assert outbox(settings) == []


def test_marque_blanche_partenaire(settings):
    _setup(settings, partenaire=True)
    alertes.process_scan(settings, "s2")
    msgs = [email.message_from_bytes(p.read_bytes(), policy=policy.default) for p in outbox(settings)]
    assert msgs and all(m["To"] == "esn@partenaire.fr" and "[ESN Sécu]" in m["Subject"] for m in msgs)


def test_rappel_autorisation(settings, monkeypatch):
    monkeypatch.setenv("VS_ADMIN_EMAIL", "admin@vigisurface.fr")
    store = DbAuthorizationStore(settings)
    store.add(Authorization(reference="AUT-2026-010", client="X", domaines=["exemple.fr"], ips=["203.0.113.10"],
                            debut=date.today() - timedelta(days=300), fin=date.today() + timedelta(days=10),
                            signee=True))
    assert alertes.authorization_reminders(settings) == ["AUT-2026-010"]
    assert alertes.authorization_reminders(settings) == []


def test_erreur_smtp_journalisee(settings, monkeypatch):
    monkeypatch.setenv("VS_SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("VS_SMTP_PORT", "1")
    _setup(settings)
    alertes.process_scan(settings, "s2")
    with session_scope(settings) as s:
        assert all(e.statut == "erreur" for e in s.query(Envoi))
        assert all(a.envoyee_le is None for a in s.query(Alerte))
