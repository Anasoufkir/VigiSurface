import email
import gzip
from datetime import datetime, timedelta, timezone
from email import policy

import pytest
from fastapi.testclient import TestClient

from vigisurface import interne, mail
from vigisurface.config import get_settings
from vigisurface.db import session_scope
from vigisurface.db.models import Alerte, AnalyseInterne, Client, Serveur
from vigisurface.mail import outbox
from vigisurface.models import Severity, Status

from .test_espace import connect
from .test_web import TOKEN, login


@pytest.fixture
def online(settings, monkeypatch):
    """check_sec en ligne mais sur les avis FICTIFS du jeu de démonstration (aucun accès réseau)."""
    from checksec import demo, feeds

    monkeypatch.setattr(feeds, "_default_http", demo.fake_http)
    monkeypatch.setenv("VS_OFFLINE", "0")
    monkeypatch.setenv("VS_ADMIN_EMAIL", "admin@vigisurface.fr")
    return get_settings()


@pytest.fixture
def web(settings, monkeypatch):
    monkeypatch.setenv("VS_WEB_TOKEN", TOKEN)
    from vigisurface.web import admin, espace, interne as web_interne
    from vigisurface.web.app import app

    admin.login_limiter.clear()
    espace.ip_limiter.clear()
    espace.email_limiter.clear()
    web_interne.agent_limiter.clear()
    web_interne.upload_limiter.clear()
    return TestClient(app, base_url="https://testserver")


def make(settings, offre="complet", methode="script", partenaire=False):
    with session_scope(settings) as s:
        p = None
        if partenaire:
            p = Client(nom="ESN", email="esn@esn.fr", offre="partenaire", marque="ESN Sécu")
            s.add(p)
            s.flush()
        c = Client(nom="Exemple", email="dg@exemple.fr", offre="final" if p else offre, niveau=offre,
                   partenaire_id=p.id if p else None)
        s.add(c)
        s.flush()
        srv = Serveur(client_id=c.id, nom="srv-web01", hote="203.0.113.10" if methode == "ssh" else "",
                      methode=methode)
        s.add(srv)
        s.flush()
        return c.id, srv.id


def test_collecte_analyse_alerte_et_pdf(online):
    from checksec import demo

    cid, sid = make(online)
    aid = interne.submit_collection(online, sid, demo.current_collection(), "script", "test")
    with session_scope(online) as s:
        row = s.get(AnalyseInterne, aid)
        assert row.statut == "terminé", row.message
        assert row.verdict == "red" and row.compromission > 0 and row.vuln > 0 and row.kev > 0
        assert not any(k.startswith("_") for k in row.resultat)
        alerts = s.query(Alerte).filter(Alerte.analyse_id == aid).all()
        assert alerts and all(a.scan_id is None for a in alerts) and all(a.envoyee_le for a in alerts)
        assert any("srv-web01" in a.titre for a in alerts)
    msg = email.message_from_bytes(outbox(online)[-1].read_bytes(), policy=policy.default)
    assert "Alerte" in msg["Subject"] and msg["To"] == "dg@exemple.fr"
    assert "/desabonnement/" in msg["List-Unsubscribe"] and msg["List-Unsubscribe-Post"]
    html = msg.get_body(("html",)).get_content()
    assert "cid:logo@vigisurface" in html and "Anas OUFKIR" in html and "Mentions légales" in html
    assert any(p.get_content_type() == "image/png" for p in msg.walk())
    assert "Se désabonner" in msg.get_body(("plain",)).get_content()
    pdf = interne.write_internal_pdf(online, aid)
    assert pdf.read_bytes()[:4] == b"%PDF" and (pdf.parent / "rapport-technique.html").exists()

    # même état analysé de nouveau : aucune nouvelle alerte
    n = len(outbox(online))
    aid2 = interne.submit_collection(online, sid, demo.current_collection(), "script", "test")
    with session_scope(online) as s:
        assert s.get(AnalyseInterne, aid2).statut == "terminé"
        assert s.query(Alerte).filter(Alerte.analyse_id == aid2).count() == 0
    assert len(outbox(online)) == n


def test_reference_et_fusion_dans_la_note(online):
    from checksec import demo

    from vigisurface import charts, report
    from vigisurface.grading import compute_score
    from vigisurface.models import Mode, ScanResult

    cid, sid = make(online)
    bad = interne.submit_collection(online, sid, demo.current_collection(), "script", "test")
    assert interne.save_reference(online, bad)  # compromission : refusé
    good = interne.submit_collection(online, sid, demo.baseline_collection(), "script", "test")
    assert interne.save_reference(online, good) == []
    assert interne.reference_path(online, sid).exists()

    interne.submit_collection(online, sid, demo.current_collection(), "script", "test")
    findings, names = interne.internal_findings(online, cid)
    assert names and names[0].startswith("srv-web01")
    assert all(f.category == "Serveurs" for f in findings)
    assert any(f.status == Status.vulnerable and f.kev for f in findings)
    assert any(f.severity == Severity.critique and "srv-web01" in f.title for f in findings)
    r = ScanResult(scan_id="x", target="exemple.fr", mode=Mode.actif, started_at=datetime.now(timezone.utc),
                   findings=findings, internal_servers=names)
    r.score, r.grade = compute_score(r.findings)
    assert r.grade in ("E", "F")
    assert "Serveurs" in report.tested_categories(r)
    assert "Serveurs" in charts.category_chart(r.findings, report.tested_categories(r))
    html = report.render_html(r)
    assert "Analyse interne (lecture seule)" in html
    plain = ScanResult(scan_id="y", target="exemple.fr", mode=Mode.actif, started_at=datetime.now(timezone.utc))
    assert "Serveurs" not in charts.category_chart([], report.tested_categories(plain))


def test_pas_de_fusion_pour_essentiel(online):
    from checksec import demo

    cid, sid = make(online, offre="essentiel")
    interne.submit_collection(online, sid, demo.current_collection(), "script", "test")
    assert interne.internal_findings(online, cid) == ([], [])
    with session_scope(online) as s:
        assert s.query(Alerte).count() == 0


def test_collecte_invalide(settings):
    with pytest.raises(ValueError):
        interne.validate_collection("bonjour")


def test_commande_ssh(settings):
    srv = Serveur(id=1, client_id=1, nom="a", hote="203.0.113.10", port=2222, utilisateur="audit", mode_ssh="forced")
    cmd = interne.ssh_command(settings, srv)
    assert cmd[-2:] == ["audit@203.0.113.10", "audit-collect"] and "BatchMode=yes" in cmd and "2222" in cmd
    srv.mode_ssh = "push"
    assert interne.ssh_command(settings, srv)[-1] == "bash -s"


def test_ssh_refuse_sans_autorisation(settings):
    cid, sid = make(settings, methode="ssh")
    aid = interne.start_ssh(settings, sid, "planificateur", origine="planifié")
    with session_scope(settings) as s:
        row = s.get(AnalyseInterne, aid)
        assert row.statut == "refusé" and "autoris" in row.message.lower()


def test_planification_ssh_mensuelle(settings):
    from vigisurface.planning import schedule_internal

    cid, sid = make(settings, methode="ssh")
    with session_scope(settings) as s:
        srv = s.get(Serveur, sid)
        srv.mensuel, srv.prochaine_analyse = True, datetime.now(timezone.utc) - timedelta(minutes=1)
    created = schedule_internal(settings)
    assert len(created) == 1
    with session_scope(settings) as s:
        assert s.get(Serveur, sid).prochaine_analyse > datetime.now(timezone.utc)
    assert schedule_internal(settings) == []


def test_agent_api(online, web):
    from checksec import demo

    cid, sid = make(online, offre="continu", methode="agent")
    token = interne.new_agent_token(online, sid)
    body = gzip.compress(demo.baseline_collection().encode())
    headers = {"Authorization": f"Bearer {token}", "Content-Encoding": "gzip", "Content-Type": "text/plain"}
    assert web.post("/api/agent/collecte", content=body, headers={**headers, "Authorization": "Bearer vsa_x"}
                    ).status_code == 401
    r = web.post("/api/agent/collecte", content=body, headers=headers)
    assert r.status_code == 202, r.text
    with session_scope(online) as s:
        row = s.get(AnalyseInterne, r.json()["analyse"])
        assert row.source == "agent" and row.statut == "terminé"
        assert s.get(Serveur, sid).agent_dernier_contact is not None
    assert web.post("/api/agent/collecte", content=body, headers=headers).status_code == 429
    with session_scope(online) as s:
        s.get(Client, cid).offre = "essentiel"
    web.post("/api/agent/collecte", content=body, headers=headers)
    from vigisurface.web import interne as web_interne
    web_interne.agent_limiter.clear()
    assert web.post("/api/agent/collecte", content=body, headers=headers).status_code == 403


def test_agents_silencieux(online):
    cid, sid = make(online, offre="continu", methode="agent")
    interne.new_agent_token(online, sid)
    with session_scope(online) as s:
        s.get(Serveur, sid).cree_le = datetime.now(timezone.utc) - timedelta(hours=5)
    assert len(interne.silent_agents(online)) == 1
    assert interne.silent_agents(online) == []  # signalé une seule fois
    msg = email.message_from_bytes(outbox(online)[-1].read_bytes(), policy=policy.default)
    assert msg["To"] == "admin@vigisurface.fr" and "silencieux" in msg["Subject"]


def test_scripts_installation(web, settings):
    agent = web.get("/installation/install-agent.sh").text
    assert 'URL="https://localhost:4443"' in agent and "vsa_" in agent and "{{" not in agent
    ssh = web.get("/installation/install-ssh.sh").text
    assert 'SOURCE_IP="198.51.100.7"' in ssh and "audit-collect" in ssh
    assert web.get("/installation/audit-collect.sh").text.startswith("#!/usr/bin/env bash")
    unit = web.get("/installation/vigisurface-agent.service").text
    assert "ProtectSystem=strict" in unit
    assert web.get("/installation/inconnu.sh").status_code == 404


def test_admin_serveurs_et_types(web, online):
    from checksec import demo

    login(web)
    cid, _ = make(online, offre="complet")
    r = web.post(f"/admin/clients/{cid}/serveurs", data={"nom": "srv-db01", "methode": "ssh",
                                                           "hote": "203.0.113.11", "mensuel": "true"},
                 follow_redirects=False)
    assert r.status_code == 303
    assert interne.public_key(online).startswith("ssh-ed25519 ")
    page = web.get(f"/admin/clients/{cid}").text
    assert "srv-db01" in page and "install-ssh.sh" in page and "install-agent.sh" in page
    frag = web.get(f"/admin/types-scan?client_id={cid}").text
    assert "interne:" in frag and "Scan externe + analyse interne" in frag
    with session_scope(online) as s:
        srv_id = s.query(Serveur).filter(Serveur.nom == "srv-web01").one().id
        ess = Client(nom="Ess", email="e@e.fr", offre="essentiel")
        s.add(ess)
        s.flush()
        ess_id = ess.id
    frag = web.get(f"/admin/types-scan?client_id={ess_id}").text
    assert "interne:" not in frag and "Rien à installer" in frag
    assert "Analyse interne réservée" in web.post("/admin/scans", data={"type": f"interne:{srv_id}",
                                                                       "client_id": ess_id}).text
    files = {"fichier": ("collecte.txt.gz", gzip.compress(demo.current_collection().encode()), "application/gzip")}
    assert web.post(f"/admin/serveurs/{srv_id}/collecte", files=files, follow_redirects=False).status_code == 303
    with session_scope(online) as s:
        aid = s.query(AnalyseInterne).filter(AnalyseInterne.serveur_id == srv_id).one().id
    detail = web.get(f"/admin/analyses/{aid}").text
    assert "ÉCART SUSPECT" in detail and "Paquets à mettre à jour" in detail
    assert web.get(f"/admin/analyses/{aid}/rapport.pdf").content[:4] == b"%PDF"
    assert web.get(f"/admin/analyses/{aid}/technique.html").status_code == 200
    assert web.post(f"/admin/analyses/{aid}/reference").status_code == 409
    assert "Dernières analyses internes" in web.get("/admin").text


def test_jeton_agent_affiche_une_fois(web, settings):
    login(web)
    cid, sid = make(settings, offre="continu", methode="agent")
    page = web.post(f"/admin/serveurs/{sid}/jeton").text
    assert "vsa_" in page and "Affiché une seule fois" in page
    with session_scope(settings) as s:
        assert len(s.get(Serveur, sid).agent_jeton_hash) == 64


def test_espace_client_serveurs(web, online):
    from checksec import demo

    cid, sid = make(online, offre="complet")
    connect(web, online, "dg@exemple.fr")
    page = web.get("/espace").text
    assert "Serveurs : analyse interne" in page and "audit-collect.sh" in page
    files = {"fichier": ("c.txt", demo.baseline_collection().encode(), "text/plain")}
    r = web.post(f"/espace/serveurs/{sid}/collecte", files=files, follow_redirects=False)
    assert r.status_code == 303
    with session_scope(online) as s:
        aid = s.query(AnalyseInterne).one().id
    assert "srv-web01" in web.get(f"/espace/analyses/{aid}").text
    assert web.get(f"/espace/analyses/{aid}/rapport.pdf").content[:4] == b"%PDF"
    assert web.post(f"/espace/serveurs/{sid}/collecte", files={"fichier": ("c.txt", b"nimporte", "text/plain")}
                    ).status_code == 400


def test_desabonnement(web, settings):
    cid, _ = make(settings, offre="essentiel")
    token = mail.unsubscribe_token(cid)
    assert mail.verify_unsubscribe(token) == cid and mail.verify_unsubscribe(token + "x") is None
    assert web.get("/desabonnement/1.faux").status_code == 404
    assert "Préférences e-mail" in web.get(f"/desabonnement/{token}").text
    web.post(f"/desabonnement/{token}", data={"choix": "rapports"})
    with session_scope(settings) as s:
        c = s.get(Client, cid)
        assert not c.rapports_email and c.alertes
    web.post(f"/desabonnement/{token}", data={"List-Unsubscribe": "One-Click"})
    with session_scope(settings) as s:
        c = s.get(Client, cid)
        assert not c.rapports_email and not c.alertes


def test_marque_blanche_des_emails(settings):
    cid, _ = make(settings, offre="essentiel", partenaire=True)
    with session_scope(settings) as s:
        c = s.get(Client, cid)
        b = mail.branding(settings, c, unsubscribe=True)
        text, html = mail.render("lien", b=b, url="https://x/espace/lien/t", minutes=20)
    assert b["nom"] == "ESN Sécu" and b["marque_blanche"]
    assert "VigiSurface" not in html and "ESN Sécu" in html and "esn@esn.fr" in text
    assert "cid:logo" not in html
    b2 = mail.branding(settings)
    t2, h2 = mail.render("lien", b=b2, url="https://x", minutes=20)
    assert "Vigi<span" in h2 and "Fondateur, VigiSurface" in t2 and b2["desabonnement_url"] is None
