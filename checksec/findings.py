"""Modèle commun des constats."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

# Catégories :
#   compromise : indicateur de compromission possible  -> verdict ROUGE
#   drift      : écart par rapport à la référence validée -> verdict ROUGE (à valider)
#   vuln       : CVE applicable                          -> verdict ORANGE
#   patch      : correctif installé mais pas actif (reboot / redémarrage service) -> ORANGE
#   hardening  : configuration à risque                  -> ORANGE (si >= moyenne)
#   coverage   : limite de l'analyse (ce qui n'a PAS pu être vérifié) -> empêche le VERT « complet »
SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_FR = {"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible", "info": "info"}

ATTACK = {
    "T1053.003": "Tâche planifiée : Cron",
    "T1098.004": "Manipulation de compte : clés SSH autorisées",
    "T1136.001": "Création de compte local",
    "T1078.003": "Comptes valides : comptes locaux",
    "T1548.003": "Élévation : sudo et mise en cache sudo",
    "T1543.002": "Service système : systemd",
    "T1574.006": "Détournement de flux : ld.so.preload / LD_PRELOAD",
    "T1554": "Compromission d'un binaire logiciel de l'hôte",
    "T1556.003": "Modification du processus d'authentification : PAM",
    "T1620": "Chargement de code réfléchi / exécution sans fichier",
    "T1036.005": "Usurpation : nom ou emplacement légitime",
    "T1571": "Port non standard / nouveau service à l'écoute",
    "T1190": "Exploitation d'une application exposée",
    "T1068": "Exploitation pour élévation de privilèges",
}


@dataclass
class Finding:
    key: str                      # identifiant stable (sert aux exceptions/acceptations)
    category: str
    severity: str
    title: str
    detail: str = ""
    evidence: List[str] = field(default_factory=list)
    recommendation: str = ""
    attack: List[str] = field(default_factory=list)
    extra: Dict = field(default_factory=dict)
    accepted: Optional[Dict] = None   # exception / VEX appliquée

    def to_dict(self) -> Dict:
        d = asdict(self)
        d["severity_fr"] = SEV_FR[self.severity]
        d["attack_names"] = {t: ATTACK.get(t, "") for t in self.attack}
        return d


def sort_key(f: Finding):
    return (SEVERITIES.index(f.severity), f.category, f.title)
