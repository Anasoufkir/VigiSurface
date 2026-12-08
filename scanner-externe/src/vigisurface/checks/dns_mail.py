from __future__ import annotations

import dns.exception
import dns.resolver

from ..models import Finding, Severity

DKIM_SELECTORS = [
    "default", "selector1", "selector2", "google", "k1", "k2", "mail",
    "dkim", "s1", "s2", "smtp", "mx", "ovh", "mailjet", "sendinblue", "brevo",
]


class DnsClient:
    def __init__(self, timeout: float = 5.0):
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = timeout

    def query(self, name: str, rtype: str) -> list[str]:
        try:
            answer = self.resolver.resolve(name, rtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
                dns.exception.Timeout, dns.resolver.YXDOMAIN):
            return []
        out = []
        for r in answer:
            if rtype == "TXT":
                out.append(b"".join(r.strings).decode("utf-8", "replace"))
            else:
                out.append(r.to_text())
        return out


def resolve_ips(dns_client: DnsClient, host: str) -> list[str]:
    ips = dns_client.query(host, "A") + dns_client.query(host, "AAAA")
    return sorted(set(ips))


def mail_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) > 2 and parts[0] in {"www", "mail", "webmail", "extranet", "portail"}:
        return ".".join(parts[1:])
    return host


def check_spf(records: list[str]) -> list[Finding]:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return [Finding(
            category="E-mail", severity=Severity.moyenne, title="SPF absent",
            detail="Aucun enregistrement SPF : n'importe qui peut envoyer des e-mails au nom du domaine.",
            recommendation="Publier un enregistrement TXT v=spf1 listant vos serveurs d'envoi et terminant par -all ou ~all.",
        )]
    if len(spf) > 1:
        return [Finding(
            category="E-mail", severity=Severity.moyenne, title="Plusieurs SPF",
            detail="Plusieurs enregistrements SPF rendent la politique invalide.",
            recommendation="Fusionner en un seul enregistrement v=spf1.",
        )]
    rec = spf[0].lower()
    if "+all" in rec.split():
        return [Finding(
            category="E-mail", severity=Severity.haute, title="SPF autorise tout le monde (+all)",
            detail=spf[0], recommendation="Remplacer +all par -all ou ~all.",
        )]
    if "?all" in rec.split() or not any(t.endswith("all") for t in rec.split()):
        return [Finding(
            category="E-mail", severity=Severity.basse, title="SPF trop permissif",
            detail=spf[0], recommendation="Terminer l'enregistrement par -all ou ~all.",
        )]
    return []


def check_dmarc(records: list[str]) -> list[Finding]:
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        return [Finding(
            category="E-mail", severity=Severity.moyenne, title="DMARC absent",
            detail="Sans DMARC, les e-mails usurpant le domaine ne sont ni bloqués ni signalés.",
            recommendation="Publier _dmarc avec p=none et rua=, puis passer à p=quarantine puis p=reject.",
        )]
    tags = {}
    for part in dmarc[0].split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip().lower()
    policy = tags.get("p", "")
    if policy == "none":
        return [Finding(
            category="E-mail", severity=Severity.basse, title="DMARC en observation (p=none)",
            detail=dmarc[0],
            recommendation="Après analyse des rapports, passer à p=quarantine puis p=reject.",
        )]
    if policy not in {"quarantine", "reject"}:
        return [Finding(
            category="E-mail", severity=Severity.moyenne, title="DMARC invalide",
            detail=dmarc[0], recommendation="Corriger la balise p= (none, quarantine ou reject).",
        )]
    return []


def check_dkim(dns_client: DnsClient, domain: str) -> tuple[list[Finding], list[str]]:
    found = []
    for sel in DKIM_SELECTORS:
        recs = dns_client.query(f"{sel}._domainkey.{domain}", "TXT")
        if any("p=" in r for r in recs):
            found.append(sel)
    if found:
        return [], found
    return [Finding(
        category="E-mail", severity=Severity.info, title="DKIM non trouvé sur les sélecteurs courants",
        detail="Aucune clé DKIM sur les 16 sélecteurs les plus utilisés. Votre fournisseur peut utiliser un autre nom.",
        recommendation="Vérifier que vos e-mails sortants sont signés DKIM.",
    )], []


def check_caa(records: list[str]) -> list[Finding]:
    if records:
        return []
    return [Finding(
        category="DNS", severity=Severity.info, title="Pas d'enregistrement CAA",
        detail="Toute autorité de certification peut émettre un certificat pour ce domaine.",
        recommendation="Publier un enregistrement CAA limitant les autorités autorisées (ex. letsencrypt.org).",
    )]


def run_dns_mail_checks(dns_client: DnsClient, host: str) -> tuple[list[Finding], dict]:
    domain = mail_domain(host)
    findings: list[Finding] = []
    mx = dns_client.query(domain, "MX")
    txt = dns_client.query(domain, "TXT")
    dmarc = dns_client.query(f"_dmarc.{domain}", "TXT")
    caa = dns_client.query(domain, "CAA")
    ns = dns_client.query(domain, "NS")
    findings += check_spf(txt)
    findings += check_dmarc(dmarc)
    dkim_findings, selectors = check_dkim(dns_client, domain) if mx else ([], [])
    findings += dkim_findings
    findings += check_caa(caa)
    info = {"domaine_mail": domain, "mx": mx, "ns": ns, "dkim": selectors}
    return findings, info
