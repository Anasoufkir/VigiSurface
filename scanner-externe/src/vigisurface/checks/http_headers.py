from __future__ import annotations

import re

import httpx

from ..models import Finding, Severity

USER_AGENT = "VigiSurface/0.1 (+audit d'exposition autorise)"

HEADER_RULES = [
    ("strict-transport-security", Severity.moyenne, "HSTS absent",
     "Le navigateur n'est pas obligé d'utiliser HTTPS.",
     "Ajouter Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    ("content-security-policy", Severity.basse, "CSP absente",
     "Pas de politique limitant les scripts chargés par le site.",
     "Définir une Content-Security-Policy adaptée au site."),
    ("x-content-type-options", Severity.basse, "X-Content-Type-Options absent",
     "Le navigateur peut deviner le type des fichiers.",
     "Ajouter X-Content-Type-Options: nosniff."),
    ("referrer-policy", Severity.info, "Referrer-Policy absente",
     "Les adresses visitées peuvent fuiter vers d'autres sites.",
     "Ajouter Referrer-Policy: strict-origin-when-cross-origin."),
]

VERSION_RE = re.compile(r"\d+\.\d+")


def analyze_headers(url: str, headers: dict[str, str]) -> list[Finding]:
    h = {k.lower(): v for k, v in headers.items()}
    findings = []
    https = url.startswith("https://")
    for name, sev, title, detail, reco in HEADER_RULES:
        if name == "strict-transport-security" and not https:
            continue
        if name not in h:
            findings.append(Finding(category="Site web", severity=sev, title=title,
                                    detail=detail, recommendation=reco, asset=url))
    csp = h.get("content-security-policy", "")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        findings.append(Finding(
            category="Site web", severity=Severity.basse, title="Protection anti-clickjacking absente",
            detail="Le site peut être intégré dans une page tierce.",
            recommendation="Ajouter X-Frame-Options: DENY ou frame-ancestors dans la CSP.", asset=url))
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        value = h.get(name, "")
        if value and VERSION_RE.search(value):
            findings.append(Finding(
                category="Site web", severity=Severity.basse, title=f"Version divulguée ({name})",
                detail=f"{name}: {value}",
                recommendation="Masquer la version du logiciel dans les en-têtes.", asset=url))
    return findings


def fetch(client: httpx.Client, url: str) -> httpx.Response | None:
    try:
        return client.get(url)
    except httpx.HTTPError:
        return None


def run_http_checks(host: str, timeout: float = 10.0,
                    transport: httpx.BaseTransport | None = None) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    info: dict = {}
    with httpx.Client(timeout=timeout, follow_redirects=False, verify=False,
                      headers={"User-Agent": USER_AGENT}, transport=transport) as client:
        r_http = fetch(client, f"http://{host}/")
        r_https = fetch(client, f"https://{host}/")
        if r_https is not None and r_https.is_redirect:
            loc = r_https.headers.get("location", "")
            if loc.startswith(f"https://{host}"):
                r_https = fetch(client, loc) or r_https
    if r_http is not None:
        info["http_status"] = r_http.status_code
        loc = r_http.headers.get("location", "")
        if not (r_http.is_redirect and loc.startswith("https://")):
            findings.append(Finding(
                category="Site web",
                severity=Severity.moyenne if r_https is not None else Severity.haute,
                title="Pas de redirection vers HTTPS",
                detail=f"http://{host}/ répond {r_http.status_code} sans rediriger vers HTTPS.",
                recommendation="Rediriger tout le trafic HTTP vers HTTPS (301).",
                asset=f"http://{host}/"))
    if r_https is not None:
        info["https_status"] = r_https.status_code
        info["server"] = r_https.headers.get("server", "")
        findings += analyze_headers(f"https://{host}/", dict(r_https.headers))
    elif r_http is not None and not r_http.is_redirect:
        findings += analyze_headers(f"http://{host}/", dict(r_http.headers))
    if r_http is None and r_https is None:
        info["web"] = "aucun site web joignable"
    return findings, info
