from datetime import datetime, timedelta, timezone

from vigisurface.checks import dns_mail, http_headers, ports, tls
from vigisurface.models import Service, Severity, Status

from .conftest import FakeDns


def titles(findings):
    return {f.title for f in findings}


def test_spf():
    assert titles(dns_mail.check_spf([])) == {"SPF absent"}
    assert titles(dns_mail.check_spf(["v=spf1 +all"])) == {"SPF autorise tout le monde (+all)"}
    assert titles(dns_mail.check_spf(["v=spf1 include:_spf.google.com ?all"])) == {"SPF trop permissif"}
    assert dns_mail.check_spf(["v=spf1 mx -all"]) == []
    assert titles(dns_mail.check_spf(["v=spf1 -all", "v=spf1 mx -all"])) == {"Plusieurs SPF"}


def test_dmarc():
    assert titles(dns_mail.check_dmarc([])) == {"DMARC absent"}
    assert titles(dns_mail.check_dmarc(["v=DMARC1; p=none; rua=mailto:a@b.fr"])) == {"DMARC en observation (p=none)"}
    assert dns_mail.check_dmarc(["v=DMARC1; p=reject"]) == []


def test_dns_complet():
    dns = FakeDns({
        ("exemple.fr", "MX"): ["10 mx.exemple.fr."],
        ("exemple.fr", "TXT"): ["v=spf1 mx -all"],
        ("_dmarc.exemple.fr", "TXT"): ["v=DMARC1; p=quarantine"],
        ("selector1._domainkey.exemple.fr", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"],
        ("exemple.fr", "CAA"): ['0 issue "letsencrypt.org"'],
    })
    findings, info = dns_mail.run_dns_mail_checks(dns, "www.exemple.fr")
    assert findings == []
    assert info["dkim"] == ["selector1"]


def test_dkim_absent_a_verifier():
    dns = FakeDns({("exemple.fr", "MX"): ["10 mx."]})
    findings, _ = dns_mail.run_dns_mail_checks(dns, "exemple.fr")
    dkim = [f for f in findings if f.title == "DKIM non trouvé"]
    assert dkim and dkim[0].status == Status.a_verifier


def test_entetes_http():
    f = http_headers.analyze_headers("https://exemple.fr/", {"Server": "Apache/2.4.41 (Ubuntu)"})
    t = titles(f)
    assert {"HSTS absent", "CSP absente", "Version divulguée (server)",
            "Protection anti-clickjacking absente"} <= t
    ok = http_headers.analyze_headers("https://exemple.fr/", {
        "Strict-Transport-Security": "max-age=1", "Content-Security-Policy": "frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Server": "nginx"})
    assert ok == []


def test_http_redirection():
    import httpx

    def handler(request):
        if request.url.scheme == "http":
            return httpx.Response(200, headers={"Server": "nginx"})
        return httpx.Response(200, headers={"Strict-Transport-Security": "max-age=1"})

    findings, info = http_headers.run_http_checks("exemple.fr", transport=httpx.MockTransport(handler))
    assert "Pas de redirection vers HTTPS" in titles(findings)
    assert info["https_status"] == 200


def test_certificat():
    now = datetime(2026, 12, 7, tzinfo=timezone.utc)
    assert titles(tls.cert_findings("h", 443, now - timedelta(days=2), None, now)) == {"Certificat expiré"}
    assert titles(tls.cert_findings("h", 443, now + timedelta(days=5), None, now)) == {"Certificat expire bientôt"}
    assert tls.cert_findings("h", 443, now + timedelta(days=80), None, now) == []
    assert "Certificat non valide" in titles(tls.cert_findings("h", 443, None, "self-signed", now))


NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><address addr="203.0.113.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.10" extrainfo="Ubuntu Linux; protocol 2.0"><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="5.7.33"><cpe>cpe:/a:mysql:mysql:5.7.33</cpe></service></port>
<port protocol="tcp" portid="25"><state state="filtered"/></port>
</ports></host></nmaprun>"""


def test_parse_nmap():
    services = ports.parse_nmap_xml(NMAP_XML)
    assert [s.port for s in services] == [22, 3306]
    assert services[0].cpes[0] == "cpe:/a:openbsd:openssh:8.9p1"


def test_commande_nmap_sans_scripts():
    cmd = ports.build_command(["203.0.113.10"], 100, 50)
    assert "--script" not in " ".join(cmd) and "-sC" not in cmd and "-A" not in cmd
    assert cmd[cmd.index("--max-rate") + 1] == "50"
    assert "-sT" in cmd and "-6" not in cmd
    assert "-6" in ports.build_command(["2001:db8::1"], 100, 50)


def test_ports_sensibles():
    f = ports.port_findings([Service(ip="1.2.3.4", port=3306), Service(ip="1.2.3.4", port=443)])
    assert len(f) == 1 and f[0].severity == Severity.haute
