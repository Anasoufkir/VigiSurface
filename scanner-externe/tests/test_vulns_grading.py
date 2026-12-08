import json

from vigisurface.grading import compute_score
from vigisurface.models import Finding, Service, Severity, Status
from vigisurface.vulns import VulnDb, cpe22_to_23, is_backport, passive_vuln_findings, service_vuln_findings


def test_retroportage():
    assert is_backport(Service(ip="x", port=22, product="OpenSSH", version="8.9p1 Ubuntu 3ubuntu0.10"))
    assert is_backport(Service(ip="x", port=22, product="OpenSSH", version="9.2p1 Debian 2+deb12u2"))
    assert not is_backport(Service(ip="x", port=80, product="nginx", version="1.18.0"))


def test_cpe():
    assert cpe22_to_23("cpe:/a:openbsd:openssh:8.9p1") == "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"
    assert cpe22_to_23("cpe:/a:openbsd:openssh") is None


def _db(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "kev.json").write_text(json.dumps(["CVE-2023-0001"]))
    (cache / "nvd_cpe_2_3_a_openbsd_openssh_8_9p1_.json").write_text(json.dumps(
        [{"id": "CVE-2023-0001", "cvss": 8.1}, {"id": "CVE-2023-0002", "cvss": 5.3}]))
    (cache / "nvd_cpe_2_3_a_nginx_nginx_1_18_0_.json").write_text(json.dumps(
        [{"id": "CVE-2021-23017", "cvss": 7.7}]))
    return VulnDb(cache, online=False)


def _ssh(version):
    return Service(ip="1.1.1.1", port=22, product="OpenSSH", version=version,
                   cpes=["cpe:/a:openbsd:openssh:8.9p1"])


def test_faille_certaine_version_amont(tmp_path):
    db = _db(tmp_path)
    web = Service(ip="1.1.1.1", port=80, product="nginx", version="1.18.0", cpes=["cpe:/a:nginx:nginx:1.18.0"])
    f = service_vuln_findings([web], db)[0]
    assert f.status == Status.vulnerable and f.severity == Severity.haute and "Certain" in f.detail


def test_distribution_confirmee_par_osv(tmp_path):
    db = _db(tmp_path)
    (tmp_path / "cache" / "osv_Ubuntu_22_04_LTS_openssh_1_8_9p1_3ubuntu0_10.json").write_text(
        json.dumps(["CVE-2023-0001"]))
    f = service_vuln_findings([_ssh("8.9p1 Ubuntu 3ubuntu0.10")], db)[0]
    assert f.status == Status.vulnerable and f.kev and f.severity == Severity.critique
    assert f.cves == ["CVE-2023-0001"] and "Ubuntu 22.04" in f.detail


def test_distribution_a_jour(tmp_path):
    db = _db(tmp_path)
    (tmp_path / "cache" / "osv_Debian_12_openssh_1_9_2p1_2_deb12u5.json").write_text("[]")
    svc = _ssh("9.2p1 Debian 2+deb12u5")
    f = service_vuln_findings([svc], db)[0]
    assert f.severity == Severity.info and "à jour" in f.title and f.status == Status.constat


def test_distribution_non_verifiable(tmp_path):
    f = service_vuln_findings([_ssh("8.9p1 Ubuntu 3ubuntu0.10")], _db(tmp_path))[0]
    assert f.status == Status.non_confirme and f.severity == Severity.info
    assert compute_score([f]) == (100, "A")


def test_parse_distro():
    from vigisurface import distro
    p = distro.parse(_ssh("8.9p1 Ubuntu 3ubuntu0.10"))
    assert (p.ecosystem, p.name, p.version) == ("Ubuntu:22.04:LTS", "openssh", "1:8.9p1-3ubuntu0.10")
    p = distro.parse(_ssh("9.2p1 Debian 2+deb12u5"))
    assert (p.ecosystem, p.version) == ("Debian:12", "1:9.2p1-2+deb12u5")
    assert distro.parse(_ssh("8.0p1 Ubuntu 1")) is None


def test_failles_passives(tmp_path):
    f = passive_vuln_findings({"1.1.1.1": ["CVE-2023-0001"], "2.2.2.2": []}, _db(tmp_path))
    assert len(f) == 1 and f[0].status == Status.non_confirme and f[0].kev


def F(sev, status=Status.constat, kev=False, cat="X"):
    return Finding(category=cat, severity=sev, title="t", status=status, kev=kev)


def test_note():
    assert compute_score([]) == (100, "A")
    assert compute_score([F(Severity.basse), F(Severity.info)])[1] == "A"
    assert compute_score([F(Severity.moyenne, cat="a"), F(Severity.moyenne, cat="b")])[1] == "B"
    assert compute_score([F(Severity.critique)])[1] == "D"
    assert compute_score([F(Severity.critique, Status.vulnerable, kev=True)])[1] == "E"
    assert compute_score([F(Severity.critique, Status.non_confirme, kev=True)])[1] == "A"
    many = [F(Severity.critique, cat=c) for c in "abcd"]
    assert compute_score(many) == (0, "F")
