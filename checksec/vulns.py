"""Corrélation CVE et priorisation par le risque réel (exploitation connue, probabilité, exposition)."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Set, Tuple

from . import cvss
from .collection import Collection
from .feeds import Feeds
from .findings import Finding
from .inventory import OSInfo, Package, osv_ecosystem, query_name_version
from .sources import cve_links

KERNEL_SOURCES = re.compile(r"^linux(-signed)?(-[a-z0-9.]+)?$|^kernel$")

PRIORITY_RULES = [
    ("P1", "Exploitée activement (catalogue CISA KEV)"),
    ("P1", "Service exposé sur le réseau ET (EPSS ≥ 10 % ou CVSS ≥ 7)"),
    ("P2", "EPSS ≥ 10 % ou CVSS ≥ 9"),
    ("P3", "CVSS ≥ 7 ou service exposé sur le réseau"),
    ("P4", "Autres CVE applicables"),
]
PRIO_SEVERITY = {"P1": "critical", "P2": "high", "P3": "medium", "P4": "low"}


# ---------------------------------------------- mises à jour éditeur --
def vendor_security_updates(col: Collection) -> List[Dict]:
    """Ce que l'éditeur lui-même signale comme correctif de sécurité disponible (source faisant foi)."""
    out = []
    for l in col.lines("security_updates"):
        if l.startswith("apt Inst "):
            m = re.match(r"apt Inst (\S+) (?:\[(\S+)\] )?\((\S+) ([^\[]+?)(?: \[[^\]]+\])?\)", l)
            if m:
                origin = m.group(4)
                out.append({"package": m.group(1), "installed": m.group(2) or "", "candidate": m.group(3),
                            "origin": origin, "security": "security" in origin.lower()})
        elif l.startswith(("dnf ", "yum ")):
            p = l.split()
            if len(p) >= 4 and re.match(r"^[A-Z]+SA-", p[1]):
                out.append({"package": p[3], "installed": "", "candidate": p[3], "origin": p[1] + " " + p[2],
                            "security": True})
    return out


# ------------------------------------------------- exposition réseau --
def listening_table(col: Collection, pkgs: List[Package]) -> List[Dict]:
    """Services à l'écoute : protocole, adresse, port, processus, binaire, paquet, exposé ou local."""
    by_bin = {p.name: p for p in pkgs}
    procs = {}
    for l in col.lines("listening_procs"):
        f = l.split("\t")
        if len(f) >= 3:
            procs[f[0]] = (f[1].replace(" (deleted)", ""), f[2])
    rows, seen = [], set()
    for l in col.lines("listening"):
        f = l.split()
        if len(f) < 5:
            continue
        local = f[4] if f[0] in ("tcp", "udp") else f[3]
        addr, _, port = local.rpartition(":")
        addr = addr.strip("[]")
        public = not (addr.startswith("127.") or addr in ("::1", "localhost") or addr.endswith("%lo"))
        names = sorted(set(re.findall(r'\("([^"]+)"', l)))
        pids = re.findall(r"pid=(\d+)", l)
        exe, pkg = procs.get(pids[0], ("", "")) if pids else ("", "")
        key = (f[0], addr, port)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"proto": f[0], "address": addr or "*", "port": port, "process": ",".join(names),
                     "exe": exe, "package": pkg, "source": by_bin[pkg].source if pkg in by_bin else pkg,
                     "public": public})
    rows.sort(key=lambda r: (not r["public"], r["proto"], int(r["port"]) if r["port"].isdigit() else 0))
    return rows


def exposed_packages(col: Collection, pkgs: List[Package]) -> Dict[str, Set[str]]:
    """paquet source -> {binaires à l'écoute} ; ne compte pas l'écoute uniquement sur localhost."""
    by_bin = {p.name: p for p in pkgs}
    public_pids: Set[str] = set()
    for l in col.lines("listening"):
        f = l.split()
        if len(f) < 5:
            continue
        local = f[4] if f[0] in ("tcp", "udp") else f[3]
        host = local.rsplit(":", 1)[0].strip("[]")
        if host.startswith("127.") or host in ("::1", "localhost") or host.endswith("%lo"):
            continue
        public_pids.update(re.findall(r"pid=(\d+)", l))
    out: Dict[str, Set[str]] = {}
    for l in col.lines("listening_procs"):
        f = l.split("\t")
        if len(f) < 3 or f[0] not in public_pids or not f[2]:
            continue
        p = by_bin.get(f[2])
        src = p.source if p else f[2]
        out.setdefault(src, set()).add(f[1].replace(" (deleted)", ""))
        out.setdefault(f[2], set()).add(f[1].replace(" (deleted)", ""))
    return out


# --------------------------------------------------- lecture d'un avis --
def _cves(v: Dict) -> List[str]:
    ids = [v.get("id", "")] + list(v.get("aliases", []) or []) + list(v.get("upstream", []) or [])
    return sorted({i for i in ids if i.startswith("CVE-")})


def _severity(v: Dict) -> Tuple[Optional[float], str, bool]:
    """(score CVSS v3, libellé, exploitable à distance)"""
    best: Optional[float] = None
    vector, label, network = "", "", False
    entries = list(v.get("severity", []) or [])
    for aff in v.get("affected", []) or []:
        entries += list(aff.get("severity", []) or [])
    for s in entries:
        t, score = s.get("type", ""), str(s.get("score", ""))
        if t.startswith("CVSS_V3"):
            b = cvss.base_score(score)
            if b is not None and (best is None or b > best):
                best, vector = b, score
        elif t.startswith("CVSS_V4"):
            network = network or cvss.network_exploitable(score)
        elif t == "Ubuntu" and not label:
            label = score.lower()
    if vector:
        network = network or cvss.network_exploitable(vector)
    return best, label or cvss.qualitative(best), network


def _fixed_version(v: Dict, ecosystem: str, name: str) -> Optional[str]:
    for aff in v.get("affected", []) or []:
        pkg = aff.get("package", {}) or {}
        if pkg.get("name") != name or pkg.get("ecosystem", "").split(":")[0] != ecosystem.split(":")[0]:
            continue
        for r in aff.get("ranges", []) or []:
            for ev in r.get("events", []) or []:
                if "fixed" in ev:
                    return ev["fixed"]
    return None


# ------------------------------------------------------- priorisation --
def prioritize(kev: bool, epss: Optional[float], score: Optional[float], exposed: bool) -> Tuple[str, str]:
    e = epss or 0.0
    s = score or 0.0
    if kev:
        return "P1", PRIORITY_RULES[0][1]
    if exposed and (e >= 0.10 or s >= 7.0):
        return "P1", PRIORITY_RULES[1][1]
    if e >= 0.10 or s >= 9.0:
        return "P2", PRIORITY_RULES[2][1]
    if s >= 7.0 or exposed:
        return "P3", PRIORITY_RULES[3][1]
    return "P4", PRIORITY_RULES[4][1]


def analyze(col: Collection, os: OSInfo, pkgs: List[Package], feeds: Feeds,
            kernel_outdated: bool = False) -> Tuple[List[Finding], Dict]:
    ecosystem, eco_note = osv_ecosystem(os)
    stats = {"ecosystem": ecosystem, "ecosystem_note": eco_note, "packages_queried": 0,
             "packages_unknown": 0, "advisories": 0, "cves": 0}
    if not ecosystem or not pkgs:
        return [Finding(key="coverage:osv-unsupported", category="coverage", severity="high",
                        title="Corrélation CVE impossible", detail=eco_note)], stats

    # Une requête par (nom, version) unique — sources Debian dédupliquées
    qmap: Dict[Tuple[str, str, str], List[Package]] = {}
    for p in pkgs:
        n, v = query_name_version(p)
        qmap.setdefault((ecosystem, n, v), []).append(p)
    stats["packages_queried"] = len(qmap)
    results = feeds.osv_query(list(qmap))
    unknown = [q for q, r in results.items() if r is None]
    stats["packages_unknown"] = len(unknown)

    exposed = exposed_packages(col, pkgs)
    kev = feeds.kev() or {}
    kev_ok = feeds.available("CISA KEV")

    # (paquet source, CVE ou id d'avis) -> données
    rows: Dict[Tuple[str, str], Dict] = {}
    for q, ids in results.items():
        if not ids:
            continue
        _, name, version = q
        for vid in ids:
            v = feeds.osv_vuln(vid) or {"id": vid}
            stats["advisories"] += 1
            score, label, network = _severity(v)
            fixed = _fixed_version(v, ecosystem, name)
            for cve in _cves(v) or [vid]:
                key = (name, cve)
                row = rows.setdefault(key, {
                    "package": name, "version": version, "cve": cve, "advisories": set(), "score": None,
                    "label": label, "network": False, "fixed": fixed, "cvss_from": None,
                    "summary": v.get("summary") or (v.get("details") or "")[:200],
                    "binaries": sorted({p.name for p in qmap[q]})})
                row["advisories"].add(vid)
                if score is not None and (row["score"] is None or score > row["score"]):
                    row["score"], row["label"], row["cvss_from"] = score, label, vid
                row["network"] = row["network"] or network
                row["fixed"] = row["fixed"] or fixed
                if not row["summary"]:
                    row["summary"] = v.get("summary") or ""

    cve_ids = sorted({r["cve"] for r in rows.values() if r["cve"].startswith("CVE-")})
    epss = feeds.epss(cve_ids) if cve_ids else {}
    stats["cves"] = len(cve_ids)

    findings: List[Finding] = []
    for (name, cve), r in sorted(rows.items()):
        e = (epss.get(cve) or {}).get("epss")
        pct = (epss.get(cve) or {}).get("percentile")
        is_kev = cve in kev
        is_exposed = name in exposed
        prio, reason = prioritize(is_kev, e, r["score"], is_exposed)
        is_kernel = bool(KERNEL_SOURCES.match(name))
        evidence = [f"paquet source {name} {r['version']}",
                    f"binaires installés : {', '.join(r['binaries'][:6])}",
                    f"avis : {', '.join(sorted(r['advisories']))} (source : {ecosystem} via OSV)"]
        if is_exposed:
            evidence.append(f"service exposé : {', '.join(sorted(exposed[name]))}")
        if is_kev:
            evidence.append(f"CISA KEV depuis {kev[cve].get('dateAdded')}"
                            + (" — utilisée par des rançongiciels" if kev[cve].get("ransomware") == "Known" else ""))
        if e is not None:
            evidence.append(f"EPSS {e:.1%} (centile {pct:.0%})" if pct is not None else f"EPSS {e:.1%}")
        if is_kernel and kernel_outdated:
            evidence.append("ATTENTION : le noyau actif est plus ancien que le paquet évalué")
        reco = (f"Mettre à jour {name} vers {r['fixed']} ou plus récent." if r["fixed"]
                else "Pas de correctif publié par la distribution : mesure compensatoire "
                     "(désactiver la fonctionnalité, filtrage réseau) et déclaration VEX si non exploitable.")
        if is_kernel:
            reco += " Redémarrer ensuite pour activer le noyau corrigé."
        findings.append(Finding(
            key=f"vuln:{name}:{cve}", category="vuln", severity=PRIO_SEVERITY[prio],
            title=f"{cve} — {name}", detail=r["summary"], evidence=evidence, recommendation=reco,
            attack=["T1190"] if is_exposed and r["network"] else (["T1068"] if is_kernel else []),
            extra={"cve": cve, "package": name, "version": r["version"], "fixed": r["fixed"],
                   "cvss": r["score"], "severity_label": r["label"], "epss": e, "epss_percentile": pct,
                   "kev": is_kev, "exposed": is_exposed, "network": r["network"], "priority": prio,
                   "priority_reason": reason, "kernel": is_kernel, "binaries": r["binaries"],
                   "advisories": sorted(r["advisories"]), "cvss_from": r["cvss_from"],
                   "source": ecosystem,
                   "links": cve_links(cve, ecosystem, sorted(r["advisories"]), is_kev)}))

    if unknown:
        findings.append(Finding(
            key="coverage:osv-unknown", category="coverage", severity="high",
            title=f"CVE non vérifiées pour {len(unknown)} paquet(s) sur {len(qmap)}",
            detail="La source OSV n'a pas pu être interrogée et aucun cache n'existe pour ces paquets : "
                   "impossible d'affirmer l'absence de CVE.",
            evidence=[f"{n} {v}" for _, n, v in unknown[:15]]))
    if not kev_ok:
        findings.append(Finding(key="coverage:kev", category="coverage", severity="medium",
                                title="Catalogue CISA KEV indisponible",
                                detail="La priorisation « exploitée activement » n'a pas pu être appliquée."))
    return findings, stats
