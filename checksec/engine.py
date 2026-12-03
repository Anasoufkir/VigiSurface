"""Orchestration de l'analyse et calcul du verdict."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import baseline as bl
from . import checks, exceptions, vulns
from .collection import Collection
from .feeds import Feeds
from .findings import Finding, sort_key
from .inventory import parse_os, parse_packages, sbom

VERDICTS = {
    "red": ("ÉCART SUSPECT", "Indicateur de compromission ou écart non validé par rapport à la référence : "
                             "investigation requise avant toute autre action."),
    "orange": ("À CORRIGER", "Aucun indicateur de compromission, mais des CVE applicables, des correctifs "
                             "non actifs ou une configuration à risque."),
    "incomplete": ("NON CONCLUANT", "Rien d'anormal dans ce qui a pu être vérifié, mais une vérification essentielle "
                                    "a manqué (voir « couverture incomplète ») : impossible d'affirmer que le serveur "
                                    "est conforme."),
    "green": ("CONFORME", "Aucune CVE connue applicable dans les sources consultées, aucun correctif en "
                          "attente d'activation, aucun écart par rapport à la référence."),
}

ANALYZER_VERSION = "1.4.0"


def verdict(findings: List[Finding]) -> str:
    """Rouge > orange > (vert seulement si la couverture est complète, sinon non concluant)."""
    v = _raw_verdict(findings)
    if v == "green" and not completeness(findings)["complete"]:
        return "incomplete"
    return v


def _raw_verdict(findings: List[Finding]) -> str:
    active = [f for f in findings if f.accepted is None]
    if any(f.category == "compromise" for f in active) or \
            any(f.category == "drift" and f.severity in ("critical", "high") for f in active):
        return "red"
    if any(f.category in ("vuln", "patch") for f in active) or \
            any(f.category in ("hardening", "drift") and f.severity in ("critical", "high", "medium")
                for f in active):
        return "orange"
    return "green"


def completeness(findings: List[Finding]) -> Dict:
    """Le vert n'a de valeur que si la couverture est complète : on le dit explicitement."""
    gaps = [f for f in findings if f.category == "coverage" and f.severity in ("critical", "high", "medium")
            and f.accepted is None]
    return {"complete": not gaps, "blocking_gaps": [f.title for f in gaps]}


def run(col: Collection, feeds: Feeds, baseline_path: Optional[str] = None, vex_path: Optional[str] = None,
        accept_path: Optional[str] = None, now: Optional[float] = None) -> Dict:
    now = now or time.time()
    os_info = parse_os(col)
    pkgs = parse_packages(col)

    findings: List[Finding] = checks.run_all(col, os_info, pkgs, now)
    ks = checks.kernel_status(col)
    vfind, vstats = vulns.analyze(col, os_info, pkgs, feeds, kernel_outdated=ks["outdated"])
    findings += vfind

    snap = bl.snapshot(col, pkgs)
    base_doc = bl.load(baseline_path) if baseline_path else None
    if base_doc:
        findings += bl.compare(base_doc, snap)
    else:
        findings.append(Finding(
            key="coverage:no-baseline", category="coverage", severity="medium",
            title="Aucune référence validée pour ce serveur",
            detail="Sans référence, seuls les indicateurs absolus (intégrité éditeur, UID 0, ld.so.preload, "
                   "exécution sans fichier) sont détectés ; les ajouts de comptes, clés, tâches ou services "
                   "ne peuvent pas être repérés.",
            recommendation="Créer une référence (checksec baseline) une fois le serveur jugé sain."))

    warnings = exceptions.apply(findings, vex_path, accept_path, col.hostname)
    findings.sort(key=sort_key)
    v = verdict(findings)
    ts = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vuln_active = [f for f in findings if f.category == "vuln" and f.accepted is None]
    return {
        "host": col.hostname,
        "analyzed_at": ts,
        "analyzer_version": ANALYZER_VERSION,
        "collection": {"collected_at": col.meta.get("collected_at"), "sha256": col.sha256,
                       "collector_version": col.meta.get("collector_version"), "complete": col.complete,
                       "as_root": col.is_root},
        "os": {"id": os_info.id, "version": os_info.version_id, "pretty": os_info.pretty},
        "kernel": ks,
        "packages_count": len(pkgs),
        "vuln_stats": vstats,
        "sources": feeds.sources_report(),
        "baseline": {"used": bool(base_doc), "created_at": (base_doc or {}).get("created_at"),
                     "collection_sha256": (base_doc or {}).get("collection_sha256")},
        "verdict": v,
        "verdict_label": VERDICTS[v][0],
        "verdict_text": VERDICTS[v][1],
        "completeness": completeness(findings),
        "counts": {
            "compromise": sum(1 for f in findings if f.category == "compromise" and not f.accepted),
            "drift": sum(1 for f in findings if f.category == "drift" and not f.accepted),
            "vuln": len(vuln_active),
            "vuln_by_priority": {p: sum(1 for f in vuln_active if f.extra.get("priority") == p)
                                 for p in ("P1", "P2", "P3", "P4")},
            "kev": sum(1 for f in vuln_active if f.extra.get("kev")),
            "patch": sum(1 for f in findings if f.category == "patch" and not f.accepted),
            "hardening": sum(1 for f in findings if f.category == "hardening" and not f.accepted),
            "accepted": sum(1 for f in findings if f.accepted),
        },
        "vendor_updates": vulns.vendor_security_updates(col),
        "exposure": vulns.listening_table(col, pkgs),
        "access": {
            "uid0": sorted(u for u, d in snap["users"].items() if d.startswith("uid=0 ")),
            "interactive_users": sorted(u for u, d in snap["users"].items()
                                        if not d.endswith(("nologin", "false", "sync", "halt", "shutdown"))),
            "priv_groups": snap["priv_groups"],
            "sudo_rules": {p: [l for l in rules if not l.startswith(("Defaults", "@include", "#include"))]
                           for p, rules in snap["sudoers"].items()},
            "ssh_keys": [dict(zip(("user", "file", "fingerprint"), k.split("\t")[:3])) for k in snap["ssh_keys"]],
        },
        "priority_rules": vulns.PRIORITY_RULES,
        "exception_warnings": warnings,
        "findings": [f.to_dict() for f in findings],
        "_snapshot": snap,
        "_sbom": sbom(pkgs, os_info, col.hostname, ts),
    }


def blocking_for_baseline(result: Dict) -> List[str]:
    """Refuser de « valider » comme référence un serveur qui présente des indicateurs de compromission."""
    return [f["title"] for f in result["findings"]
            if f["category"] == "compromise" and not f.get("accepted")]
