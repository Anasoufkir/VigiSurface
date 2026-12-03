# Sources des données et confidentialité

[← Retour au README](../README.md)

Un résultat de sécurité n'a de valeur que si l'on sait **d'où il vient** et **qui peut le voir**.

## Sommaire

1. [D'où viennent les informations](#1-doù-viennent-les-informations)
2. [Comment vérifier un résultat soi-même](#2-comment-vérifier-un-résultat-soi-même)
3. [Pourquoi les avis des distributions plutôt que la NVD seule](#3-pourquoi-les-avis-des-distributions-plutôt-que-la-nvd-seule)
4. [Confidentialité : où vont les données](#4-confidentialité--où-vont-les-données)
5. [Qui peut lire les résultats](#5-qui-peut-lire-les-résultats)

---

## 1. D'où viennent les informations

### Sources interrogées

| Source | Publiée par | Utilisée pour | Fraîcheur |
|---|---|---|---|
| **[OSV.dev](https://osv.dev)** | Base ouverte de vulnérabilités (projet open source initié par Google), qui agrège les **avis officiels des distributions** : Debian Security Tracker (DSA, DLA), Ubuntu (USN), AlmaLinux (ALSA), Rocky Linux (RLSA) | Savoir si une CVE s'applique à la **version exacte installée** (backports compris) et quelle version la corrige | Continue ; cache local 24 h |
| **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** | CISA — agence américaine de cybersécurité et de sécurité des infrastructures | Savoir si la faille est **exploitée réellement** → priorité 1 | Plusieurs ajouts par semaine ; cache 24 h |
| **[FIRST EPSS](https://www.first.org/epss/)** | FIRST — Forum of Incident Response and Security Teams | **Probabilité d'exploitation** dans les 30 jours | Quotidienne ; cache 24 h |

### Référentiels

| Référentiel | Publié par | Rôle dans check_sec |
|---|---|---|
| [CVE](https://www.cve.org) | Programme CVE (CVE.org, opéré par MITRE) | Identifiant unique de chaque vulnérabilité |
| [CVSS 3.x](https://www.first.org/cvss/) | FIRST | Gravité, calculée à partir du vecteur publié **dans l'avis** (le rapport indique lequel) |
| [NVD](https://nvd.nist.gov) | NIST (États-Unis) | Lien de consultation de chaque CVE |
| [MITRE ATT&CK](https://attack.mitre.org) | MITRE | Rattachement des indicateurs de compromission et des écarts aux techniques d'attaque |
| Empreintes éditeur | La distribution du serveur (paquets signés) | Contrôle d'intégrité `dpkg --verify` / `rpm -Va` |
| [OpenVEX](https://openvex.dev) | OpenSSF | Format standard des déclarations « CVE non applicable » |

### Traçabilité dans chaque rapport

![Chaque CVE avec sa source et ses liens de vérification](images/rapport-cve-sources.png)

- La section **Sources et traçabilité** liste chaque source consultée, **l'organisme qui la publie**, ce à quoi
  elle a servi, **la date des données** et le mode (en ligne, cache, indisponible).
- **Chaque CVE** indique l'avis qui la déclare applicable, l'avis d'où provient son score CVSS, et des liens de
  vérification : avis (OSV), suivi de la distribution (Debian / Ubuntu), CVE.org, NVD, et CISA KEV le cas échéant.
- L'**empreinte SHA-256 de la collecte** permet de prouver sur quelles données brutes repose le rapport.
- Si une source n'a pas pu être consultée, le verdict devient ⚪ **NON CONCLUANT** : l'outil n'affirme jamais
  qu'un serveur est conforme sans avoir pu le vérifier.

---

## 2. Comment vérifier un résultat soi-même

Pour une CVE du rapport :

1. Cliquer sur **« Avis … »** : fiche OSV de l'avis officiel, avec les versions affectées et la version corrigée.
2. Cliquer sur **« Debian Security Tracker »** ou **« Ubuntu Security »** : statut de la CVE pour chaque version de
   la distribution, publié par l'équipe sécurité de la distribution elle-même.
3. Comparer avec la version installée affichée dans la colonne *Paquet / version* du rapport.
4. Pour la priorité : vérifier la présence dans le catalogue **CISA KEV** et le score **EPSS**.

Sur le serveur, la version installée se confirme avec `dpkg -l <paquet>` ou `rpm -q <paquet>`.

---

## 3. Pourquoi les avis des distributions plutôt que la NVD seule

Debian, Ubuntu ou Red Hat corrigent souvent une faille **sans changer le numéro de version principal** du
logiciel (« backport »). Un outil qui compare seulement les numéros de version à la NVD déclare alors vulnérable
un paquet déjà corrigé : c'est la première cause de faux positifs, qui noient les vraies alertes.

check_sec s'appuie donc sur les **avis de la distribution** (la source qui sait ce qu'elle a corrigé), sur le
**paquet source** et la **version de la distribution** ; la NVD n'est utilisée que comme lien de consultation.

---

## 4. Confidentialité : où vont les données

```
 Serveur audité ──SSH chiffré──▶ Bastion (vous) ──HTTPS──▶ OSV / EPSS / KEV
   tout reste ici                 tout reste ici            uniquement des données publiques,
   (rien n'est écrit)             (fichiers 0600)           sans rien qui identifie vos serveurs
```

| Destination | Ce qui est envoyé |
|---|---|
| Bastion (votre machine) | La collecte complète, via SSH chiffré, avec clé d'hôte vérifiée |
| OSV.dev | **Noms et versions des paquets** installés, et l'écosystème (ex. « Debian:12 ») |
| FIRST EPSS | **Identifiants des CVE** trouvées (ex. « CVE-2024-1234 ») |
| CISA KEV | **Rien** : le catalogue public est téléchargé en entier |
| Toute autre destination | **Rien** |

**Jamais transmis à l'extérieur** : nom ou adresse du serveur, comptes, clés SSH, règles sudo, ports, processus,
configuration, résultats, rapports. L'outil ne contient ni télémétrie ni statistiques d'usage.

**Aucune requête externe** avec l'option `--offline` (le cache local est alors seul utilisé).

Côté serveur : les empreintes de mots de passe ne quittent jamais la machine (seul l'état *défini / vide /
verrouillé* est collecté), aucune clé privée n'est lue, et rien n'est écrit sur le disque.

---

## 5. Qui peut lire les résultats

| Élément | Emplacement | Droits |
|---|---|---|
| Rapports HTML / JSON, SBOM, collectes brutes | `reports/` sur le bastion | Fichiers `0600`, dossier `0700` : **seul le compte qui a lancé l'audit** |
| Références | `baselines/` | `0600` / `0700` |
| Vue du périmètre | `reports/perimetre-*` | `0600` |
| Cache des sources | `~/.cache/checksec` | `0600` / `0700` |

- Les fichiers sont **créés directement** avec ces droits : ils ne sont jamais lisibles par d'autres, même
  un instant.
- Les rapports HTML ne chargent **aucune ressource externe** (pas de police, script ni image distants) et
  n'envoient aucune information de provenance lorsqu'on clique sur un lien (`no-referrer`).
- Seul l'**administrateur du bastion** (et `root` sur cette machine) peut donc exploiter les résultats. Protégez le
  bastion en conséquence : accès restreint, disque chiffré, sauvegardes protégées.
- **Laboratoire Docker uniquement** : `CHECKSEC_PRIVATE=0` rend les rapports lisibles depuis la machine hôte. À ne
  pas utiliser en production.

> Un rapport décrit précisément les faiblesses d'un serveur : ne le publiez pas, ne l'envoyez pas par une
> messagerie non chiffrée, et ne le déposez pas sur un partage ouvert.
