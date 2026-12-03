"""Calcul du score de base CVSS v3.x à partir d'un vecteur (spécification FIRST 3.1)."""
from __future__ import annotations

import math
from typing import Dict, Optional

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def parse_vector(vector: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in vector.split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k] = v
    return out


def base_score(vector: str) -> Optional[float]:
    m = parse_vector(vector)
    if not m.get("CVSS", "").startswith("3"):
        return None
    try:
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + expl), 10))
    return _roundup(min(impact + expl, 10))


def network_exploitable(vector: str) -> bool:
    return parse_vector(vector).get("AV") == "N"


def qualitative(score: Optional[float]) -> str:
    if score is None:
        return "inconnue"
    if score >= 9.0:
        return "critique"
    if score >= 7.0:
        return "élevée"
    if score >= 4.0:
        return "moyenne"
    if score > 0:
        return "faible"
    return "aucune"
