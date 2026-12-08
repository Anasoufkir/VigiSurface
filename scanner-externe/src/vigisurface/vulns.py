from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from . import distro
from .models import Finding, Service, Severity, Status

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_URL = "https://api.osv.dev/v1/query"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")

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

    def osv_package(self, pkg: "distro.DistroPackage") -> list[str] | None:
        key = "osv_" + re.sub(r"[^a-zA-Z0-9]+", "_", f"{pkg.ecosystem}_{pkg.name}_{pkg.version}") + ".json"
        cached = self._cache_get(key, 86400)
        if cached is not None:
            return list(cached)
        if not self.online:
            return None
        body = {"package": {"name": pkg.name, "ecosystem": pkg.ecosystem}, "version": pkg.version}
        try:
            r = self._http().post(OSV_URL, json=body)
            r.raise_for_status()
            vulns = r.json().get("vulns", [])
        except (httpx.HTTPError, ValueError):
            return None
        cves: set[str] = set()
        for v in vulns:
            for ident in [v.get("id", "")] + v.get("aliases", []) + v.get("upstream", []):
                cves.update(CVE_RE.findall(ident))
        out = sorted(cves)
        self._cache_put(key, out)
        return out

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


def _worst(infos: list[CveInfo]) -> Severity:
    return min((severity_from(i.cvss, i.kev, i.epss) for i in infos),
               key=lambda x: list(Severity).index(x))


def _vuln_finding(s: Service, infos: list[CveInfo], detail: str, reco: str) -> Finding:
    infos = _top(infos)
    nb_kev = sum(i.kev for i in infos)
    title = f"{service_label(s)} : {len(infos)} faille(s) confirmée(s)"
    if nb_kev:
        title += f", dont {nb_kev} exploitée(s) activement"
    return Finding(
        category="Failles", severity=_worst(infos), title=title, detail=detail,
        recommendation=reco, status=Status.vulnerable, asset=f"{s.ip}:{s.port}",
        cves=[i.cve_id for i in infos[:10]], kev=nb_kev > 0,
        epss=max((i.epss or 0) for i in infos) or None,
    )


def _service_finding(s: Service, db: VulnDb) -> Finding | None:
    nvd: list[CveInfo] = []
    for cpe in s.cpes:
        cpe23 = cpe22_to_23(cpe)
        if cpe23 and cpe23.split(":")[2] == "a":
            nvd += db.nvd_by_cpe(cpe23)
    if not is_backport(s):
        if not nvd:
            return None
        return _vuln_finding(
            s, db.enrich(nvd),
            "Certain : la version exacte annoncée figure dans les versions vulnérables publiées (NVD).",
            "Mettre à jour ce logiciel vers une version corrigée.")
    pkg = distro.parse(s)
    fixed_cves = db.osv_package(pkg) if pkg else None
    if fixed_cves is not None:
        if not fixed_cves:
            return Finding(
                category="Failles", severity=Severity.info,
                title=f"{service_label(s)} : à jour des correctifs de sécurité",
                detail=f"Certain : aucune faille connue pour la version exacte du paquet ({pkg.label}).")
        cvss = {i.cve_id: i.cvss for i in nvd}
        infos = db.enrich([CveInfo(c, cvss.get(c, 0.0)) for c in fixed_cves])
        return _vuln_finding(
            s, infos,
            f"Certain : l'avis de sécurité de la distribution liste ces failles pour la version exacte installée ({pkg.label}).",
            "Appliquer les mises à jour de sécurité du système (apt update && apt upgrade) puis redémarrer le service.")
    if not nvd:
        return None
    return Finding(
        category="Failles", severity=Severity.info, status=Status.non_confirme,
        title=f"{service_label(s)} : correctifs non vérifiables depuis l'extérieur",
        detail=("Version fournie par la distribution : ses correctifs ne changent pas le numéro affiché. "
                f"{len(nvd)} faille(s) publiée(s) pour la version d'origine, sans certitude qu'elles s'appliquent ici."),
        recommendation="Confirmer par l'analyse interne (offre Complet) ou vérifier apt list --upgradable.",
        cves=[i.cve_id for i in _top(nvd)[:10]])


def service_vuln_findings(services: list[Service], db: VulnDb) -> list[Finding]:
    groups: dict[tuple[str, str, str], list[Service]] = {}
    for s in services:
        if s.source == "nmap" and s.version:
            groups.setdefault((s.ip, s.product, s.version), []).append(s)
    findings = []
    for group in groups.values():
        f = _service_finding(group[0], db)
        if f is not None:
            f.asset = f"{group[0].ip}:" + ",".join(str(x.port) for x in group)
            findings.append(f)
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
            detail="Source passive (bannières indexées publiquement par Shodan), sans certitude.",
            recommendation="Confirmer par un scan actif autorisé.",
            status=Status.non_confirme, asset=ip, cves=[i.cve_id for i in infos[:10]],
            kev=nb_kev > 0, epss=max_epss or None,
        ))
    return findings
