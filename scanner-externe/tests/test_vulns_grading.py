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


def test_failles_service(tmp_path):
    db = _db(tmp_path)
    services = [
        Service(ip="1.1.1.1", port=22, product="OpenSSH", version="8.9p1 Ubuntu 3ubuntu0.10",
                cpes=["cpe:/a:openbsd:openssh:8.9p1"]),
        Service(ip="1.1.1.1", port=80, product="nginx", version="1.18.0", cpes=["cpe:/a:nginx:nginx:1.18.0"]),
    ]
    f = {x.asset: x for x in service_vuln_findings(services, db)}
    ssh, web = f["1.1.1.1:22"], f["1.1.1.1:80"]
    assert ssh.status == Status.a_verifier and ssh.kev and ssh.severity == Severity.critique
    assert ssh.cves[0] == "CVE-2023-0001"
    assert web.status == Status.vulnerable and web.severity == Severity.haute


def test_failles_passives(tmp_path):
    f = passive_vuln_findings({"1.1.1.1": ["CVE-2023-0001"], "2.2.2.2": []}, _db(tmp_path))
    assert len(f) == 1 and f[0].status == Status.a_verifier and f[0].kev


def F(sev, status=Status.constat, kev=False, cat="X"):
    return Finding(category=cat, severity=sev, title="t", status=status, kev=kev)


def test_note():
    assert compute_score([]) == (100, "A")
    assert compute_score([F(Severity.basse), F(Severity.info)])[1] == "A"
    assert compute_score([F(Severity.moyenne, cat="a"), F(Severity.moyenne, cat="b")])[1] == "B"
    assert compute_score([F(Severity.critique)])[1] == "D"
    assert compute_score([F(Severity.critique, Status.vulnerable, kev=True)])[1] == "E"
    assert compute_score([F(Severity.critique, Status.a_verifier, kev=True)])[1] == "C"
    many = [F(Severity.critique, cat=c) for c in "abcd"]
    assert compute_score(many) == (0, "F")
