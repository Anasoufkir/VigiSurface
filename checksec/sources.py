"""Origine des informations : qui publie chaque donnée utilisée, et liens vers les avis officiels.

Un résultat de sécurité n'est vérifiable que si l'on peut remonter à sa source. Chaque CVE du rapport
renvoie donc vers l'avis de la distribution qui la déclare applicable, et vers les références publiques.
"""
from __future__ import annotations

from typing import Dict, List, Optional
from urllib.parse import quote

# Sources interrogées par l'outil (données dynamiques)
FEEDS: Dict[str, Dict[str, str]] = {
    "OSV": {
        "publisher": "OSV.dev — base ouverte de vulnérabilités (projet open source initié par Google)",
        "role": "Avis de sécurité officiels des distributions : Debian Security Tracker (DSA, DLA), Ubuntu "
                "(USN), AlmaLinux (ALSA), Rocky Linux (RLSA). Détermine si une CVE s'applique à la version "
                "exacte installée, backports compris, et donne la version corrigée.",
        "url": "https://osv.dev",
        "frequency": "Mise à jour continue ; cache local de 24 h",
    },
    "CISA KEV": {
        "publisher": "CISA — agence américaine de cybersécurité et de sécurité des infrastructures",
        "role": "Catalogue des vulnérabilités dont l'exploitation réelle est constatée (Known Exploited "
                "Vulnerabilities). Place la CVE en priorité 1.",
        "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "frequency": "Plusieurs ajouts par semaine ; cache local de 24 h",
    },
    "FIRST EPSS": {
        "publisher": "FIRST — Forum of Incident Response and Security Teams",
        "role": "Probabilité qu'une CVE soit exploitée dans les 30 jours (Exploit Prediction Scoring System).",
        "url": "https://www.first.org/epss/",
        "frequency": "Quotidienne ; cache local de 24 h",
    },
}

# Référentiels utilisés (données statiques ou identifiants)
REFERENCES: List[Dict[str, str]] = [
    {"name": "CVE", "publisher": "Programme CVE (CVE.org, opéré par MITRE)",
     "role": "Identifiant unique de chaque vulnérabilité.", "url": "https://www.cve.org"},
    {"name": "CVSS 3.x", "publisher": "FIRST",
     "role": "Score de gravité, calculé par check_sec à partir du vecteur publié dans l'avis (le rapport indique "
             "de quel avis il provient).", "url": "https://www.first.org/cvss/"},
    {"name": "NVD", "publisher": "NIST — National Vulnerability Database",
     "role": "Fiche détaillée de chaque CVE (lien de consultation, non utilisée pour la correspondance de versions "
             "afin d'éviter les faux positifs liés aux backports).", "url": "https://nvd.nist.gov"},
    {"name": "MITRE ATT&CK", "publisher": "MITRE",
     "role": "Référentiel des techniques d'attaque auquel sont rattachés les indicateurs de compromission et les "
             "écarts.", "url": "https://attack.mitre.org"},
    {"name": "Empreintes éditeur", "publisher": "Distribution du serveur (paquets signés)",
     "role": "Contrôle d'intégrité via dpkg --verify / rpm -Va : chaque fichier est comparé à l'empreinte "
             "fournie par le paquet officiel.", "url": ""},
    {"name": "OpenVEX", "publisher": "OpenSSF",
     "role": "Format standard des déclarations « CVE non applicable » utilisées pour les exceptions.",
     "url": "https://openvex.dev"},
]


def osv_url(advisory_id: str) -> str:
    return f"https://osv.dev/vulnerability/{quote(advisory_id)}"


def cve_links(cve: str, ecosystem: Optional[str], advisories: List[str], kev: bool) -> List[Dict[str, str]]:
    """Liens de vérification d'une CVE, de la source la plus spécifique à la plus générale."""
    links: List[Dict[str, str]] = []
    for a in advisories:
        links.append({"label": f"Avis {a}", "url": osv_url(a), "kind": "avis"})
    if cve.startswith("CVE-"):
        eco = (ecosystem or "").split(":")[0]
        if eco == "Debian":
            links.append({"label": "Debian Security Tracker", "kind": "distribution",
                          "url": f"https://security-tracker.debian.org/tracker/{quote(cve)}"})
        elif eco == "Ubuntu":
            links.append({"label": "Ubuntu Security", "kind": "distribution",
                          "url": f"https://ubuntu.com/security/{quote(cve)}"})
        links.append({"label": "CVE.org", "url": f"https://www.cve.org/CVERecord?id={quote(cve)}", "kind": "cve"})
        links.append({"label": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{quote(cve)}", "kind": "cve"})
        if kev:
            links.append({"label": "CISA KEV", "url": FEEDS["CISA KEV"]["url"], "kind": "kev"})
    return links
