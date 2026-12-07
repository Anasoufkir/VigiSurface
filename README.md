<div align="center">

# check_sec

**Audit de sécurité sans agent pour serveurs Linux de production**
SSH en lecture seule · CVE priorisées par le risque réel · détection de compromission · cartographie du périmètre

![version](https://img.shields.io/badge/version-1.4.0-1f5fbf)
![python](https://img.shields.io/badge/python-%E2%89%A5%203.8-3776ab)
![dépendances](https://img.shields.io/badge/d%C3%A9pendances-aucune-2e7d32)
![agent](https://img.shields.io/badge/agent-aucun-2e7d32)
![tests](https://img.shields.io/badge/tests-28%20OK-2e7d32)

</div>

---

## Sommaire

1. [Pourquoi check_sec](#pourquoi-check_sec)
2. [Aperçu](#aperçu)
3. [Démarrage en 5 minutes](#démarrage-en-5-minutes)
4. [Mise en production](#mise-en-production)
5. [Tracer le périmètre de sécurité](#tracer-le-périmètre-de-sécurité)
6. [Veille quotidienne des failles](#veille-quotidienne-des-failles)
7. [Sources des données et confidentialité](#sources-des-données-et-confidentialité)
8. [Compatibilité](#compatibilité)
9. [Versions](#versions)
10. [Documentation](#documentation)
11. [Structure du dépôt](#structure-du-dépôt)

---

## Pourquoi check_sec

Après un incident, trois questions reviennent toujours. check_sec y répond **pour chaque serveur, avec des preuves datées** :

| Question | Ce que fait check_sec |
|---|---|
| **Le serveur est-il exposé à une faille connue ?** | Inventaire des paquets, correspondance avec les avis **de la distribution** (pas de faux positifs dus aux backports), priorisation par **exploitation constatée (CISA KEV)**, **probabilité d'exploitation (EPSS)**, **exposition réseau réelle** et CVSS. |
| **Les correctifs installés sont-ils réellement actifs ?** | Noyau en cours d'exécution comparé aux noyaux installés, services qui utilisent encore une ancienne bibliothèque en mémoire, redémarrages en attente. |
| **Le serveur a-t-il été modifié ou compromis ?** | Intégrité comparée aux **empreintes signées de l'éditeur**, écarts par rapport à une **référence validée** (comptes, sudo, clés SSH, cron, services, ports, fichiers critiques), indicateurs rattachés à **MITRE ATT&CK**. |

Et à l'échelle du parc : **quels serveurs ne sont jamais audités, qu'est-ce qui est exposé, qui a accès à quoi.**

### Verdicts

| Verdict | Signification | Code de sortie |
|---|---|:-:|
| 🟢 **CONFORME** | Aucune CVE connue applicable, correctifs actifs, aucun écart — et **toutes** les vérifications ont pu être faites | `0` |
| 🟠 **À CORRIGER** | CVE applicables, correctifs non actifs ou configuration à risque — aucun signe de compromission | `1` |
| ⚪ **NON CONCLUANT** | Rien d'anormal, mais une vérification essentielle a manqué (source CVE injoignable…) | `1` |
| 🔴 **ÉCART SUSPECT** | Indicateur de compromission ou écart non validé : **investigation avant toute autre action** | `2` |

### Principes de conception

- **Aucun agent** : un script de collecte de ~200 lignes, relu, exécuté à la demande. Pas de démon, pas de port ouvert.
- **Lecture seule** : rien n'est écrit sur le serveur ; un test automatisé le vérifie.
- **Moindre privilège** : clé SSH limitée à l'IP du bastion et au seul collecteur ; sudo limité à une commande sans argument.
- **Aucun secret ne sort** : ni empreinte de mot de passe, ni clé privée.
- **Sources officielles et traçables** : chaque CVE renvoie vers l'avis de la distribution qui la déclare applicable.
- **Résultats privés** : stockés uniquement sur le bastion, lisibles par le seul compte qui a lancé l'audit.
- **Honnêteté du résultat** : chaque rapport indique ses sources, leur date, l'empreinte de la collecte et **ce qui n'a pas pu être vérifié**.

---

## Aperçu

| Rapport d'un serveur | Vue du périmètre |
|:-:|:-:|
| [![Rapport serveur](docs/images/rapport-serveur.png)](examples/rapport-demo.html) | [![Périmètre](docs/images/perimetre.png)](examples/perimetre-demo.html) |
| Verdict, indicateurs de compromission, CVE priorisées, correctifs inactifs, couverture | Couverture, serveurs jamais audités, matrice d'exposition, matrice des accès |

> Les exemples utilisent un serveur et des CVE **fictifs** (`CVE-2099-*`).

```
 ┌──────────── Bastion ────────────┐         ┌──────── Serveur audité ────────┐
 │ python3 -m checksec scan srv01  │  SSH    │ clé : from=IP_bastion          │
 │                                 │───────▶ │       command=audit-collect    │
 │ • corrélation OSV / KEV / EPSS  │         │ sudo : 1 commande, 0 argument  │
 │ • référence + écarts ATT&CK     │ ◀─────  │ collecte en lecture seule      │
 │ • rapports HTML / JSON / SBOM   │  texte  │ (nice 19, ionice idle)         │
 │ • vue du périmètre              │         └────────────────────────────────┘
 └─────────────────────────────────┘
```

---

## Démarrage en 5 minutes

Le **laboratoire Docker** crée un bastion et une cible Debian 12 configurée exactement comme en production, puis
déroule : scan → référence → compromission simulée (inoffensive) → nouveau scan → vue du périmètre.

**Prérequis** : [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows / macOS) ou Docker Engine (Linux), démarré.

**Windows (PowerShell)**
```powershell
git clone https://github.com/Anasoufkir/check_sec.git
```
```powershell
cd check_sec\lab\docker
```
```powershell
powershell -ExecutionPolicy Bypass -File .\demo.ps1
```

**Linux / macOS**
```bash
git clone https://github.com/Anasoufkir/check_sec.git
```
```bash
cd check_sec/lab/docker && ./demo.sh
```

Résultat attendu : 🔴 **ÉCART SUSPECT**. Les rapports sont dans `lab/docker/reports/` (sous Windows, ils s'ouvrent
automatiquement). Nettoyage : `./demo.sh --clean` ou `.\demo.ps1 -Clean`.

Sans Docker, avec seulement Python 3.8+ :
```bash
./tester.sh
```

---

## Mise en production

Résumé — le détail pas à pas est dans **[docs/installation.md](docs/installation.md)**.

| Étape | Où | Action |
|:-:|---|---|
| 1 | Bastion | Créer une clé dédiée : `ssh-keygen -t ed25519 -f ~/.ssh/checksec_ed25519 -N ''` |
| 2 | Serveur | Relire puis lancer **une fois** `sudo ./deploy/install-on-server.sh "<clé publique>" <IP_bastion>` |
| 3 | Bastion | Enregistrer la clé d'hôte : `ssh-keyscan srv01 >> ~/.ssh/known_hosts` |
| 4 | Bastion | Premier audit : `python3 -m checksec scan srv01 -i ~/.ssh/checksec_ed25519` |
| 5 | Bastion | Serveur jugé sain → valider la référence : `python3 -m checksec baseline reports/srv01-….collect.txt --note "…"` |
| 6 | Bastion | Planifier l'audit hebdomadaire et la veille quotidienne : [docs/veille.md](docs/veille.md) |

Retrait complet du serveur : `sudo ./deploy/uninstall-on-server.sh`.

---

## Tracer le périmètre de sécurité

Un **inventaire CSV** (modifiable dans Excel) déclare ce qui *devrait* exister ; les audits montrent ce qui *existe*.
`checksec perimetre` croise les deux :

```bash
python3 -m checksec scan-all inventaire.csv -i ~/.ssh/checksec_ed25519
```

| Vue | Question à laquelle elle répond |
|---|---|
| **Couverture** | Quelle part du parc est auditée ? Quels serveurs ne le sont jamais, ou plus depuis trop longtemps ? |
| **Hors inventaire** | Quels serveurs tournent sans être déclarés (shadow IT) ? |
| **Matrice d'exposition** | Quel port est ouvert sur quels serveurs ? Est-ce justifié ? |
| **Matrice des accès** | Qui possède une clé SSH, un droit sudo ou l'UID 0, et sur combien de serveurs ? |
| **Risque** | Verdicts, CVE P1 / KEV, indicateurs de compromission, par zone et criticité |

Méthode complète (classification, cycle de pilotage, délais de correction, indicateurs, gouvernance) :
**[docs/perimetre.md](docs/perimetre.md)**.

---

## Veille quotidienne des failles

**Gratuit, sans service externe obligatoire** : un cron sur le bastion réanalyse chaque jour les dernières collectes
avec les sources du jour, **sans se reconnecter aux serveurs**, et ne prévient que de ce qui est **nouveau**.

| Vous êtes prévenu quand… | Exemple |
|---|---|
| une faille de vos serveurs devient **exploitée** (CISA KEV) | « La CVE OpenSSH de srv01 est maintenant exploitée » |
| une **nouvelle CVE** touche un paquet installé | Nouvel avis Debian pour PostgreSQL |
| la **priorité monte** ou l'**EPSS bondit** | P4 → P2 |
| un **produit surveillé** (même absent des serveurs) a une faille exploitée | Fortinet, VPN, logiciel métier… |
| une **source ne répond pas** ou un audit est trop ancien | Le silence n'est jamais pris pour « tout va bien » |

Notification par **e-mail** (SMTP de l'entreprise) ou **webhook** Slack, Discord, Teams, Mattermost ; option pour
masquer les noms de serveurs, ou pour n'être prévenu que des urgences (KEV, P1). Le lundi, un message est envoyé
même sans changement : preuve que la veille tourne.

```
13 7 * * *  /opt/check_sec/deploy/cron/checksec-cron.sh veille >> /var/log/checksec/veille.log 2>&1
```

Aussi fourni : **timer systemd**, exécution **dans Docker** (`docker compose run --rm --no-deps bastion veille`
depuis la racine du dépôt) et **tâche planifiée Windows**.

Mise en place en 15 minutes : **[docs/veille.md](docs/veille.md)**.

---

## Sources des données et confidentialité

**Chaque résultat est traçable jusqu'à sa source officielle.**

| Source | Publiée par | Utilisée pour |
|---|---|---|
| [OSV.dev](https://osv.dev) — avis **Debian, Ubuntu, AlmaLinux, Rocky** | Équipes sécurité des distributions, agrégées par OSV.dev | La CVE s'applique-t-elle à la version installée ? Quelle version la corrige ? |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CISA (agence américaine de cybersécurité) | La faille est-elle exploitée réellement ? |
| [FIRST EPSS](https://www.first.org/epss/) | FIRST | Probabilité d'exploitation sous 30 jours |
| [CVE](https://www.cve.org) · [NVD](https://nvd.nist.gov) · [MITRE ATT&CK](https://attack.mitre.org) | Programme CVE · NIST · MITRE | Identifiants, fiches de référence, techniques d'attaque |

Dans chaque rapport, chaque CVE affiche l'avis qui la déclare applicable et des liens de vérification
(avis, Debian Security Tracker ou Ubuntu Security, CVE.org, NVD, CISA KEV) ; la date de chaque source est indiquée.

**Les résultats restent privés et ne sont exploitables que par l'administrateur.**

| | |
|---|---|
| Où sont les résultats ? | **Uniquement sur le bastion**, fichiers lisibles par le seul compte qui a lancé l'audit (`0600`) |
| Que reçoivent les sources publiques ? | OSV : noms et versions de paquets · EPSS : identifiants CVE · KEV : rien |
| Que ne quitte jamais votre infrastructure ? | Noms et adresses des serveurs, comptes, clés, sudo, ports, configuration, résultats, rapports |
| Et sans aucun accès Internet ? | `--offline` : aucune requête externe |

Détail : **[docs/sources-et-confidentialite.md](docs/sources-et-confidentialite.md)**.

---

## Compatibilité

| Composant | Version | Prise en charge | Testé |
|---|---|:-:|:-:|
| **Serveur audité** — Debian | 10, 11, 12 | ✅ collecte + CVE (avis Debian) | 12 (données de test) |
| **Serveur audité** — Ubuntu | 20.04, 22.04, 24.04 | ✅ collecte + CVE (avis Ubuntu) | 24.04 (système réel + laboratoire) |
| **Serveur audité** — AlmaLinux / Rocky Linux | 8, 9 | ✅ collecte + CVE (errata) | non |
| **Serveur audité** — RHEL | 8, 9 | ⚠️ CVE par approximation AlmaLinux ; `dnf updateinfo` fait foi | non |
| **Serveur audité** — autres Linux | — | ⚠️ collecte seule, pas de corrélation CVE | non |
| **Bastion** — Python | ≥ 3.8 | ✅ aucune dépendance externe | 3.12, 3.13 |
| **Bastion** — système | Linux, macOS, Windows (WSL) | ✅ nécessite `ssh` | Linux |
| **Laboratoire** — Docker | Compose v2 | ✅ `demo.sh` (Linux/macOS), `demo.ps1` (Windows) | `demo.sh` sous Linux |

« Testé » indique ce qui a réellement été exécuté ; le reste est pris en charge par le code mais reste à valider.

---

## Versions

| Version | Date | Contenu principal | Collecteur | Analyseur |
|---|---|---|:-:|:-:|
| **[1.5.0](CHANGELOG.md#150--2026-12-07)** | 2026-12-07 | Veille planifiée partout : systemd, Docker depuis la racine, tâche Windows, notifications urgentes seulement | 1.0.0 | 1.5.0 |
| **[1.4.0](CHANGELOG.md#140--2026-12-03)** | 2026-12-03 | Veille quotidienne gratuite : nouvelles failles uniquement, e-mail / Slack / Discord / Teams, lanceur cron | 1.0.0 | 1.4.0 |
| **[1.3.0](CHANGELOG.md#130--2026-12-03)** | 2026-12-03 | Sources officielles traçables pour chaque CVE, résultats privés (fichiers 0600) | 1.0.0 | 1.3.0 |
| **[1.2.0](CHANGELOG.md#120--2026-12-03)** | 2026-12-03 | Périmètre : `scan-all`, `perimetre`, matrices d'exposition et d'accès, documentation restructurée | 1.0.0 | 1.2.0 |
| **[1.1.0](CHANGELOG.md#110--2026-12-03)** | 2026-12-03 | Laboratoire Docker (Linux + Windows), verdict NON CONCLUANT, corrections | 1.0.0 | 1.1.0 |
| **[1.0.0](CHANGELOG.md#100--2026-12-03)** | 2026-12-03 | Première version : collecte, CVE, intégrité, référence, rapports | 1.0.0 | 1.0.0 |

Détail complet : **[CHANGELOG.md](CHANGELOG.md)**.

---

## Documentation

| Document | Contenu |
|---|---|
| [docs/installation.md](docs/installation.md) | Mise en place pas à pas : laboratoire, bastion, serveurs, planification, mise à jour, retrait |
| [docs/utilisation.md](docs/utilisation.md) | Commandes et options, lecture d'un rapport, priorités P1–P4, exceptions VEX, sorties |
| [docs/perimetre.md](docs/perimetre.md) | Méthode pour tracer et piloter le périmètre de sécurité |
| [docs/veille.md](docs/veille.md) | Veille quotidienne gratuite : cron, notifications, réaction aux alertes, abonnements utiles |
| [docs/sources-et-confidentialite.md](docs/sources-et-confidentialite.md) | D'où viennent les données, comment vérifier un résultat, ce qui sort (ou non) de votre infrastructure |
| [docs/modele-de-menace.md](docs/modele-de-menace.md) | Choix de sécurité, indicateurs ATT&CK, limites assumées |
| [docs/depannage.md](docs/depannage.md) | Problèmes fréquents et solutions |
| [CHANGELOG.md](CHANGELOG.md) | Historique détaillé des versions |

---

## Structure du dépôt

```
check_sec/
├── collector/
│   └── audit-collect.sh        Collecteur lecture seule — le SEUL code exécuté sur les serveurs
├── checksec/                   Analyseur (bastion), Python sans dépendance
│   ├── cli.py                  Commandes : scan, scan-all, analyze, baseline, perimetre
│   ├── collection.py           Lecture de la collecte brute
│   ├── inventory.py            Système, paquets, écosystème OSV, SBOM CycloneDX
│   ├── feeds.py                Sources OSV / CISA KEV / EPSS avec cache et mode hors ligne
│   ├── vulns.py                Corrélation CVE, exposition réseau, priorisation P1–P4
│   ├── checks.py               Intégrité, correctifs actifs, comptes, SSH, indicateurs
│   ├── baseline.py             Référence validée et écarts (MITRE ATT&CK)
│   ├── exceptions.py           OpenVEX et acceptations de risque avec expiration
│   ├── engine.py               Orchestration et verdict
│   ├── report.py               Rapport HTML autonome + JSON
│   ├── perimeter.py            Vue consolidée du périmètre
│   ├── veille.py               Veille quotidienne : nouveautés uniquement, notifications
│   ├── sources.py              Origine des données et liens vers les avis officiels
│   ├── privacy.py              Confidentialité : fichiers 0600, ce qui est envoyé ou non
│   ├── cvss.py                 Calcul CVSS 3.x
│   └── demo.py                 Scénario de démonstration (données fictives)
├── scanner-externe/            VigiSurface : scan externe non intrusif, note A-F, PDF, interface web 4443 (voir son README)
├── deploy/                     Installation / retrait sur un serveur audité
│   ├── cron/                   Lanceur des tâches planifiées, configuration, crontab d'exemple
│   ├── systemd/                Service + timer de la veille quotidienne
│   └── windows/                Veille via Docker Desktop + tâche planifiée Windows
├── lab/
│   ├── docker/                 Laboratoire bastion + cible (demo.sh, demo.ps1)
│   └── make-lab-vulnerable.sh  Variante sur VM Debian jetable
├── examples/                   Rapports de démonstration, inventaire, VEX et exceptions d'exemple
├── compose.yaml                Docker depuis la racine (reprend lab/docker/docker-compose.yml)
├── docs/                       Documentation détaillée
├── tests/                      Tests automatisés (unittest)
├── tester.sh                   Tests + démonstration en une commande
├── CHANGELOG.md
└── pyproject.toml
```
