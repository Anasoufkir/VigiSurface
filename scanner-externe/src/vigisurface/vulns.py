from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from .models import Finding, Service, Severity, Status

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

BACKPORT_RE = re.compile(
    r"(ubuntu|debian|deb\d+u\d+|\+deb|\bel\d|\.el\d|centos|red ?hat|rhel|almalinux|rocky|suse|alpine|raspbian)",
    re.IGNORECASE,
)


def is_backport(service: Service) -> bool:
    text = " ".join([service.version, service.extrainfo, service.product])
    return bool(BACKPORT_RE.search(text))


def cpe22_to_23(cpe: str) -> str | None:
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if not cpe.startswith("cpe:/"):
        return None
    parts = cpe[5:].split(":")
    if len(parts) < 4 or not parts[3]:
        return None
    parts += ["*"] * (11 - len(parts))
    return "cpe:2.3:" + ":".join(parts[:11])


def cvss_of(cve: dict) -> float:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []):
            score = m.get("cvssData", {}).get("baseScore")
            if score is not None:
                return float(score)
    return 0.0


def severity_from(cvss: float, kev: bool, epss: float | None) -> Severity:
    if kev or cvss >= 9.0:
        return Severity.critique
    if cvss >= 7.0 or (epss or 0) >= 0.5:
        return Severity.haute
    if cvss >= 4.0:
        return Severity.moyenne
    if cvss > 0:
        return Severity.basse
    return Severity.moyenne


@dataclass
class CveInfo:
    cve_id: str
    cvss: float = 0.0
    kev: bool = False
    epss: float | None = None


@dataclass
class VulnDb:
    cache_dir: Path
    online: bool = True
    nvd_api_key: str = ""
    client: httpx.Client | None = None
    _kev: set[str] | None = field(default=None, init=False)
    _last_nvd: float = field(default=0.0, init=False)

    def _http(self) -> httpx.Client:
        if self.client is None:
            self.client = httpx.Client(timeout=30, headers={"User-Agent": "VigiSurface/0.1"})
        return self.client

    def _cache_get(self, name: str, max_age: int) -> object | None:
        path = self.cache_dir / name
        if path.exists() and time.time() - path.stat().st_mtime < max_age:
            return json.loads(path.read_text(encoding="utf-8"))
        return None

    def _cache_put(self, name: str, data: object) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        (self.cache_dir / name).write_text(json.dumps(data), encoding="utf-8")

    def kev(self) -> set[str]:
        if self._kev is not None:
            return self._kev
        data = self._cache_get("kev.json", 86400)
        if data is None and self.online:
            try:
                r = self._http().get(KEV_URL)
                r.raise_for_status()
                data = [v["cveID"] for v in r.json().get("vulnerabilities", [])]
                self._cache_put("kev.json", data)
            except (httpx.HTTPError, ValueError, KeyError):
                data = None
        self._kev = set(data or [])
        return self._kev

    def epss(self, cves: list[str]) -> dict[str, float]:
        out: dict[str, float] = {}
        if not cves or not self.online:
            return out
        for i in range(0, len(cves), 100):
            chunk = cves[i:i + 100]
            try:
                r = self._http().get(EPSS_URL, params={"cve": ",".join(chunk)})
                r.raise_for_status()
                for row in r.json().get("data", []):
                    out[row["cve"]] = float(row["epss"])
            except (httpx.HTTPError, ValueError, KeyError):
                continue
        return out

    def nvd_by_cpe(self, cpe23: str) -> list[CveInfo]:
        key = "nvd_" + re.sub(r"[^a-zA-Z0-9]+", "_", cpe23) + ".json"
        cached = self._cache_get(key, 7 * 86400)
        if cached is not None:
            return [CveInfo(c["id"], c["cvss"]) for c in cached]
        if not self.online:
            return []
        wait = (0.7 if self.nvd_api_key else 6.5) - (time.time() - self._last_nvd)
        if wait > 0:
            time.sleep(wait)
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
        try:
            r = self._http().get(NVD_URL, params={"virtualMatchString": cpe23, "resultsPerPage": 200},
                                 headers=headers)
            self._last_nvd = time.time()
            r.raise_for_status()
            items = r.json().get("vulnerabilities", [])
        except (httpx.HTTPError, ValueError):
            return []
        rows = [{"id": i["cve"]["id"], "cvss": cvss_of(i["cve"])} for i in items if "cve" in i]
        self._cache_put(key, rows)
        return [CveInfo(c["id"], c["cvss"]) for c in rows]

    def enrich(self, infos: list[CveInfo]) -> list[CveInfo]:
        kev = self.kev()
        epss = self.epss([i.cve_id for i in infos])
        for i in infos:
            i.kev = i.cve_id in kev
            i.epss = epss.get(i.cve_id)
        return infos


def _top(infos: list[CveInfo]) -> list[CveInfo]:
    return sorted(infos, key=lambda i: (not i.kev, -i.cvss, -(i.epss or 0)))


def service_label(s: Service) -> str:
    return " ".join(x for x in (s.product, s.version) if x) or s.name or f"port {s.port}"


def service_vuln_findings(services: list[Service], db: VulnDb) -> list[Finding]:
    findings = []
    seen: set[tuple[str, str]] = set()
    for s in services:
        if s.source != "nmap" or not s.version:
            continue
        for cpe in s.cpes:
            cpe23 = cpe22_to_23(cpe)
            if not cpe23 or cpe23.split(":")[2] != "a" or (s.ip, cpe23) in seen:
                continue
            seen.add((s.ip, cpe23))
            infos = db.nvd_by_cpe(cpe23)
            if not infos:
                continue
            infos = _top(db.enrich(infos))
            worst = infos[0]
            backport = is_backport(s)
            sev = max((severity_from(i.cvss, i.kev, i.epss) for i in infos),
                      key=lambda x: -list(Severity).index(x))
            nb_kev = sum(i.kev for i in infos)
            title = f"{service_label(s)} : {len(infos)} faille(s) connue(s)"
            if nb_kev:
                title += f", dont {nb_kev} exploitée(s) activement"
            detail = "Correspondance par version annoncée."
            if backport:
                detail += (" Version de distribution (rétroportage possible) : "
                           "les correctifs peuvent être appliqués sans changer le numéro de version.")
            findings.append(Finding(
                category="Failles", severity=sev, title=title, detail=detail,
                recommendation=("Vérifier le niveau de correctifs du paquet (apt list --upgradable) et mettre à jour."
                                if backport else "Mettre à jour ce logiciel vers une version corrigée."),
                status=Status.a_verifier if backport else Status.vulnerable,
                asset=f"{s.ip}:{s.port}", cves=[i.cve_id for i in infos[:10]],
                kev=worst.kev, epss=max((i.epss or 0) for i in infos) or None,
            ))
    return findings


def passive_vuln_findings(ip_vulns: dict[str, list[str]], db: VulnDb) -> list[Finding]:
    findings = []
    for ip, cves in ip_vulns.items():
        if not cves:
            continue
        infos = _top(db.enrich([CveInfo(c) for c in cves]))
        nb_kev = sum(i.kev for i in infos)
        max_epss = max((i.epss or 0) for i in infos)
        sev = Severity.critique if nb_kev else (Severity.haute if max_epss >= 0.5 else Severity.moyenne)
        title = f"{ip} : {len(infos)} faille(s) signalée(s) par les bases publiques"
        if nb_kev:
            title += f", dont {nb_kev} exploitée(s) activement"
        findings.append(Finding(
            category="Failles", severity=sev, title=title,
            detail="Source passive (bannières indexées publiquement). À confirmer par le scan actif.",
            recommendation="Confirmer par un scan autorisé puis appliquer les mises à jour.",
            status=Status.a_verifier, asset=ip, cves=[i.cve_id for i in infos[:10]],
            kev=nb_kev > 0, epss=max_epss or None,
        ))
    return findings
