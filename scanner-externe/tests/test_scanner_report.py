import json

import pytest

from vigisurface import scanner
from vigisurface.checks import ports
from vigisurface.models import Mode
from vigisurface.report import render_html, write_pdf
from vigisurface.vulns import VulnDb

from .conftest import FakeDns

DNS = FakeDns({
    ("exemple.fr", "A"): ["203.0.113.10", "203.0.113.99"],
    ("exemple.fr", "TXT"): ["v=spf1 +all"],
})


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    monkeypatch.setattr(scanner, "_web_checks", lambda *a, **k: None)


def journal(settings):
    return [json.loads(line) for line in settings.journal_file.read_text().splitlines()]


def test_actif_refuse_sans_autorisation(settings):
    with pytest.raises(scanner.ScanRefused):
        scanner.run_scan("exemple.fr", Mode.actif, settings, dns_client=DNS,
                         nmap_runner=lambda *a: pytest.fail("nmap ne doit pas tourner"))
    entry = journal(settings)[-1]
    assert entry["evenement"] == "scan_refuse" and entry["cible"] == "exemple.fr"


def test_cible_invalide_refusee(settings):
    with pytest.raises(scanner.ScanRefused):
        scanner.run_scan("-iL /etc/passwd", Mode.passif, settings)


def test_actif_limite_aux_ip_autorisees(settings, authorized, tmp_path):
    calls = []

    def fake_nmap(ips, top, rate):
        calls.append((ips, top, rate))
        return ports.parse_nmap_xml(open_xml())

    result = scanner.run_scan("exemple.fr", Mode.actif, settings, dns_client=DNS,
                              vulndb=VulnDb(tmp_path / "c", online=False), nmap_runner=fake_nmap)
    assert calls == [(["203.0.113.10"], 1000, 50)]
    assert result.ips_excluded == ["203.0.113.99"]
    assert result.authorization_ref == "AUT-2026-001"
    assert any(f.title.startswith("MySQL") for f in result.findings)
    fin = journal(settings)[-1]
    assert fin["evenement"] == "scan_fin" and fin["autorisation"] == "AUT-2026-001"
    assert fin["ip_source"] == "198.51.100.7"
    assert (settings.scans_dir / result.scan_id / "resultat.json").exists()


def test_passif_hors_ligne(settings):
    result = scanner.run_scan("exemple.fr", Mode.passif, settings, dns_client=DNS)
    assert result.authorization_ref is None and result.ips_scanned == []
    assert any(f.title.startswith("SPF autorise") for f in result.findings)


def open_xml():
    from .test_checks import NMAP_XML
    return NMAP_XML


def test_pdf_deux_pages(settings, authorized, tmp_path):
    result = scanner.run_scan("exemple.fr", Mode.actif, settings, dns_client=DNS,
                              vulndb=VulnDb(tmp_path / "c", online=False),
                              nmap_runner=lambda *a: ports.parse_nmap_xml(open_xml()))
    from vigisurface.models import Finding, Severity
    result.findings += [Finding(category="Test", severity=Severity.basse, title=f"Constat {i}",
                                detail="Détail " * 20, recommendation="Faire") for i in range(30)]
    html = render_html(result, brand="ESN Partenaire")
    assert "ESN Partenaire" in html and "AUT-2026-001" in html
    path = write_pdf(result, tmp_path / "r.pdf")
    from weasyprint import HTML
    doc = HTML(string=html).render()
    assert len(doc.pages) >= 3
    assert len(HTML(string=render_html(result, annexe=False)).render().pages) == 2
    assert "<svg" in html and "Ce qu'un attaquant voit" in html
    assert "Annexe technique" in html and "Constat 29" in html
    assert path.read_bytes()[:4] == b"%PDF"


def test_mode_test_sans_autorisation(settings, monkeypatch, tmp_path):
    from vigisurface.config import get_settings

    with pytest.raises(scanner.ScanRefused):
        scanner.run_scan("exemple.fr", Mode.actif, settings, dns_client=DNS, test_bypass=True,
                         nmap_runner=lambda *a: pytest.fail("nmap ne doit pas tourner hors mode test"))
    monkeypatch.setenv("VS_MODE_TEST", "1")
    s = get_settings()
    calls = []
    dns = FakeDns({("exemple.fr", "A"): ["93.184.215.14", "10.0.0.5"]})
    result = scanner.run_scan("exemple.fr", Mode.actif, s, dns_client=dns, test_bypass=True,
                              vulndb=VulnDb(tmp_path / "c", online=False),
                              nmap_runner=lambda ips, *a: calls.append(ips) or [])
    assert calls == [["93.184.215.14"]] and result.ips_excluded == ["10.0.0.5"]
    assert result.authorization_ref == "MODE-TEST"
    assert any(e["evenement"] == "scan_sans_autorisation" for e in journal(s))
    with pytest.raises(scanner.ScanRefused):
        scanner.run_scan("exemple.fr", Mode.actif, s, dns_client=DNS, test_bypass=False,
                         nmap_runner=lambda *a: pytest.fail("planifié : autorisation toujours exigée"))
