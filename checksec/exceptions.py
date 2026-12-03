"""Gouvernance des exceptions.

* CVE : déclarations VEX au format OpenVEX (standard CISA/OpenSSF) — « non affecté, et pourquoi ».
* Autres constats : acceptations de risque explicites (clé du constat, justification, auteur, expiration).

Une exception expirée n'est plus appliquée : le constat réapparaît automatiquement.
"""
from __future__ import annotations

import json
from datetime import date
from typing import Dict, List, Optional

from .findings import Finding

VEX_SUPPRESS = {"not_affected", "fixed"}
VEX_JUSTIFICATIONS = {
    "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist",
}


def _load(path: Optional[str]) -> Dict:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _expired(exp: Optional[str], today: date) -> bool:
    if not exp:
        return False
    try:
        return date.fromisoformat(exp[:10]) < today
    except ValueError:
        return True


def apply(findings: List[Finding], vex_path: Optional[str], accept_path: Optional[str],
          host: str, today: Optional[date] = None) -> List[str]:
    """Annote les constats acceptés ; retourne des avertissements (exceptions expirées, invalides)."""
    today = today or date.today()
    warnings: List[str] = []

    vex = _load(vex_path)
    for st in vex.get("statements", []):
        cve = (st.get("vulnerability") or {}).get("name", "")
        status = st.get("status", "")
        prods = [p.get("@id", "") for p in st.get("products", []) or []]
        if status == "not_affected" and st.get("justification") not in VEX_JUSTIFICATIONS \
                and not st.get("impact_statement"):
            warnings.append(f"VEX {cve} : 'not_affected' sans justification valide — ignorée")
            continue
        if _expired(st.get("expires"), today):
            warnings.append(f"VEX {cve} expirée le {st.get('expires')} — constat réactivé")
            continue
        for f in findings:
            if f.category != "vuln" or f.extra.get("cve") != cve:
                continue
            pkg = f.extra.get("package", "")
            if prods and not any(_product_match(p, pkg, f.extra.get("binaries", []), host) for p in prods):
                continue
            if status in VEX_SUPPRESS:
                f.accepted = {"type": "VEX", "status": status, "justification": st.get("justification", ""),
                              "statement": st.get("impact_statement", ""), "author": vex.get("author", ""),
                              "expires": st.get("expires")}
            else:
                f.evidence.append(f"VEX : {status} — {st.get('impact_statement', st.get('action_statement', ''))}")

    acc = _load(accept_path)
    for a in acc.get("accept", []):
        if a.get("host") not in (None, "*", host):
            continue
        if not a.get("justification") or not a.get("by"):
            warnings.append(f"Acceptation {a.get('key')} sans justification ou auteur — ignorée")
            continue
        if _expired(a.get("expires"), today):
            warnings.append(f"Acceptation {a.get('key')} expirée le {a.get('expires')} — constat réactivé")
            continue
        for f in findings:
            if f.accepted is None and (f.key == a.get("key") or
                                       (a.get("key", "").endswith("*") and f.key.startswith(a["key"][:-1]))):
                f.accepted = {"type": "acceptation", "justification": a["justification"], "by": a["by"],
                              "expires": a.get("expires")}
    return warnings


def _product_match(pid: str, pkg: str, binaries: List[str], host: str) -> bool:
    if pid in ("*", host, f"host:{host}"):
        return True
    if pid.startswith("pkg:"):
        name = pid.split("/")[-1].split("@")[0].split("?")[0]
        return name == pkg or name in binaries
    return pid == pkg or pid in binaries
