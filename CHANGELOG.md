# Historique des versions

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ; numérotation
[SemVer](https://semver.org/lang/fr/) : **majeure** (incompatibilité) · **mineure** (fonctionnalité) · **corrective**.

## Tableau des versions

| Version | Date | Type | Résumé | Collecteur | Analyseur | Compatibilité des données |
|---|---|---|---|:-:|:-:|---|
| [1.5.0](#150--2026-12-07) | 2026-12-07 | Mineure | Veille planifiée : systemd, Docker depuis la racine, Windows, urgences seulement | 1.0.0 | 1.5.0 | Compatible 1.4 |
| [1.4.0](#140--2026-12-03) | 2026-12-03 | Mineure | Veille quotidienne gratuite et notifications | 1.0.0 | 1.4.0 | Compatible 1.3 ; la veille utilise les collectes existantes |
| [1.3.0](#130--2026-12-03) | 2026-12-03 | Mineure | Sources officielles traçables pour chaque CVE, résultats privés | 1.0.0 | 1.3.0 | Compatible 1.2 ; réanalyser (`analyze`) une collecte pour obtenir les liens de sources |
| [1.2.0](#120--2026-12-03) | 2026-12-03 | Mineure | Cartographie du périmètre, audit d'inventaire, documentation restructurée | 1.0.0 | 1.2.0 | Collectes et références 1.0 compatibles ; les rapports antérieurs n'alimentent pas les matrices d'exposition et d'accès |
| [1.1.0](#110--2026-12-03) | 2026-12-03 | Mineure | Laboratoire Docker (Linux + Windows), verdict NON CONCLUANT, corrections | 1.0.0 | 1.1.0 | Compatible 1.0 |
| [1.0.0](#100--2026-12-03) | 2026-12-03 | Majeure | Première version | 1.0.0 | 1.0.0 | — |

> Note : la chaîne de version affichée par l'analyseur (`--version`, rapports) n'est incrémentée qu'à partir de 1.2.0 ;
> les états 1.0.0 et 1.1.0 sont repérés par les étiquettes Git `v1.0.0` et `v1.1.0`.

**Mettre à jour le collecteur sur les serveurs** n'est nécessaire que lorsque la colonne *Collecteur* change
(voir [docs/installation.md](docs/installation.md#mettre-à-jour)). Jusqu'ici : jamais depuis 1.0.0.

---

## [1.5.0] — 2026-12-07

### Ajouté
| Élément | Détail |
|---|---|
| `compose.yaml` à la racine | `docker compose run --rm bastion veille` fonctionne depuis la racine du dépôt (corrige « no configuration file provided »). Reprend `lab/docker/docker-compose.yml` avec le même nom de projet (mêmes volumes). |
| Veille dans Docker | `CHECKSEC_DOCKER="1"` : le lanceur exécute la veille dans le conteneur `bastion` (`--no-deps`, sans la cible). Webhook et mot de passe SMTP passés par l'environnement ; produits surveillés dans `lab/docker/config/`. |
| systemd | `deploy/systemd/checksec-veille.service` et `.timer` : chaque jour à 7 h 13, rattrapage si le serveur était éteint, échec de l'unité seulement sur le code 3. |
| Windows | `deploy/windows/checksec-veille.ps1` et `installer-tache-veille.ps1` : tâche planifiée quotidienne avec Docker Desktop. |
| Urgences seulement | `veille --seulement-urgent` (`CHECKSEC_NOTIFIER="urgent"`) : notification uniquement pour KEV, P1 et problèmes ; le message du lundi reste envoyé. |
| Documentation | `docs/veille.md` (cron, systemd, Docker, Windows), `docs/depannage.md`. |

---

## [1.4.0] — 2026-12-03

### Ajouté
| Élément | Détail |
|---|---|
| `checksec veille` | Réanalyse quotidienne des dernières collectes avec les sources du jour, **sans accès aux serveurs**. Ne signale que les changements : nouvelle CVE, CVE devenue exploitée (KEV), priorité relevée, EPSS en forte hausse, CVE résolue. |
| Produits surveillés | `--surveiller` : nouvelles failles exploitées (KEV) pour des éditeurs ou produits choisis, même absents des serveurs. Modèle : `examples/surveillance.example.txt`. |
| Notifications gratuites | E-mail (SMTP, STARTTLS ou SSL) et webhooks Slack / Mattermost, Discord, Teams (carte adaptative), JSON. Option `--masquer-hotes`. Secrets uniquement par variables d'environnement. |
| Fiabilité | Sources injoignables, audits trop anciens ou absence de collecte sont **notifiés** ; l'état n'est mis à jour que sur une analyse complète. Résumé quotidien conservé en privé. |
| Lanceur cron | `deploy/cron/checksec-cron.sh scan\|veille`, configuration `checksec.env.example` (refus si droits ≠ 600), `crontab.example`, message de bon fonctionnement chaque lundi. |
| Documentation | `docs/veille.md` : mise en place, choix du canal, réaction aux alertes, abonnements de la communauté. |
| Tests | Scénario sur deux jours, sources coupées, première exécution incomplète, webhook et e-mail (28 tests). |

### Modifié
- Le catalogue KEV en cache conserve l'éditeur et le produit (nécessaire aux produits surveillés).

---

## [1.3.0] — 2026-12-03

### Ajouté
| Élément | Détail |
|---|---|
| Source de chaque CVE | Le rapport indique l'avis de la distribution qui déclare la CVE applicable (ex. `DSA-…`, `USN-…`) et l'avis d'où provient le score CVSS. |
| Liens de vérification | Pour chaque CVE : avis officiel (OSV), Debian Security Tracker ou Ubuntu Security, CVE.org, NVD, CISA KEV si exploitée. |
| Organismes sources | La section *Sources et traçabilité* indique pour chaque source l'organisme qui la publie, son usage et la date des données ; liste des référentiels (CVE, CVSS, NVD, MITRE ATT&CK, OpenVEX). |
| Encadré *Confidentialité* | Dans chaque rapport et dans la vue du périmètre : où sont stockés les résultats, ce qui est envoyé aux sources, ce qui ne l'est jamais. |
| `docs/sources-et-confidentialite.md` | Sources, méthode de vérification d'un résultat, flux de données, droits des fichiers. |
| Tests | Liens de sources, droits 0600/0700, désactivation pour le laboratoire (24 tests). |

### Sécurité
| Élément | Détail |
|---|---|
| Résultats privés | Rapports, collectes, SBOM, références, vue du périmètre et cache sont **créés** avec les droits `0600` (dossiers `0700`) : lisibles uniquement par le compte qui lance l'audit. |
| Aucune fuite de provenance | Rapports HTML en `no-referrer`, liens en `noopener noreferrer`. |
| Laboratoire | `CHECKSEC_PRIVATE=0` (laboratoire Docker uniquement) pour ouvrir les rapports depuis la machine hôte. |

---

## [1.2.0] — 2026-12-03

### Ajouté
| Élément | Détail |
|---|---|
| `checksec scan-all INVENTAIRE.csv` | Audite tous les serveurs d'un inventaire (adresse, utilisateur et port par ligne), continue en cas d'échec, puis produit la vue du périmètre. Code de sortie `3` si une collecte a échoué. |
| `checksec perimetre` | Vue consolidée HTML + CSV (Excel) + JSON : couverture, serveurs jamais audités / audits périmés (`--max-age`, 8 jours par défaut), serveurs hors inventaire, matrice d'exposition (port × serveurs), matrice des accès (identité × serveurs × droits), risque par serveur. |
| Inventaire CSV | Colonnes `hote;adresse;zone;criticite;proprietaire;role;utilisateur;port`, séparateur `;` ou `,`, commentaires `#`. Exemple : `examples/inventaire.example.csv`. |
| Données d'exposition et d'accès dans le JSON | `exposure` (services à l'écoute, binaire, paquet, exposé ou local) et `access` (UID 0, comptes interactifs, groupes privilégiés, règles sudo, clés SSH). |
| `--version` | Affiche la version de check_sec. |
| Laboratoire | Étape 6 « vue du périmètre » dans `demo.sh` / `demo.ps1`, commandes `labctl scan-all` et `labctl perimetre`, inventaire de labo avec un serveur jamais audité. |
| Documentation | `docs/installation.md`, `docs/utilisation.md`, `docs/perimetre.md`, `docs/depannage.md`, captures d'écran, matrice de compatibilité, ce journal. |
| Tests | Lecture d'inventaire, statuts de périmètre, matrices, audit périmé, échappement HTML (21 tests). |

### Modifié
- README réorganisé en vitrine ; le détail est déplacé dans `docs/`.

---

## [1.1.0] — 2026-12-03

### Ajouté
| Élément | Détail |
|---|---|
| Laboratoire Docker | `lab/docker/` : bastion + cible Debian 12 configurée comme en production (compte `audit`, clé `from=`/`command=`, sudo limité, clé d'hôte vérifiée). Scénario complet `demo.sh`. |
| Support Windows | `demo.ps1` (PowerShell) : même scénario, ouverture automatique du rapport. |
| Verdict ⚪ NON CONCLUANT | Le serveur n'est plus déclaré conforme si une vérification essentielle a manqué (source CVE injoignable, collecte incomplète…). |
| Vérifications au démarrage du labo | Docker installé, démarré, Compose v2 — avec un message clair sinon. |

### Corrigé
| Problème | Correction |
|---|---|
| Faux positif « fichier de paquet manquant » sur `/var/lib/apt/lists/partial` (images Docker) | Les caches APT vidés sont ignorés. |
| Compte `audit` refusé par sshd lorsque `UsePAM no` | Mot de passe `*` (inutilisable mais non « verrouillé ») au lieu de `passwd -l`. |
| Construction silencieuse du laboratoire (aucun affichage pendant plusieurs minutes) | Progression visible. |
| `docker compose up` bloqué : la cible attendait une clé jamais créée | Service `keygen` automatique. |
| Scripts cassés après un clone sous Windows (fins de ligne CRLF) | `.gitattributes` + nettoyage des retours chariot dans les images. |
| nginx du labo plantait sans IPv6 | Écoute IPv4 seule dans le labo. |

---

## [1.0.0] — 2026-12-03

### Ajouté
| Domaine | Fonctionnalités |
|---|---|
| **Collecte** | Script bash en lecture seule, priorité minimale (`nice 19`, `ionice idle`), délai par commande, aucune écriture disque, aucun secret transmis. |
| **Accès** | Installation serveur : compte `audit`, clé SSH `from=` + `command=` + `restrict`, règle sudo d'une seule commande sans argument ; mode `push` sans installation. |
| **CVE** | Correspondance sur les avis de distribution via OSV (Debian, Ubuntu, AlmaLinux, Rocky), sur le paquet source ; noyaux signés rattachés au paquet `linux`. |
| **Priorisation** | P1–P4 selon CISA KEV, EPSS, exposition réseau réelle et CVSS 3.x (calcul intégré). |
| **Correctifs actifs** | Noyau actif vs installé, processus utilisant des bibliothèques supprimées, redémarrage requis, mises à jour de sécurité proposées par l'éditeur. |
| **Intégrité** | `dpkg --verify` / `rpm -Va` contre les empreintes de l'éditeur. |
| **Indicateurs** | UID 0 supplémentaire, `ld.so.preload`, exécution depuis la mémoire (memfd), code chargé depuis /tmp puis effacé, service réseau hors paquet ou depuis un répertoire caché. |
| **Référence** | Instantané validé (comptes, groupes, sudo, clés SSH, cron, systemd, ports, fichiers critiques, paquets) ; refus de valider un serveur présentant des indicateurs de compromission ; écarts rattachés à MITRE ATT&CK. |
| **Exceptions** | OpenVEX avec justification normalisée ; acceptations de risque avec auteur et expiration. |
| **Rapports** | HTML autonome (clair/sombre, mobile), JSON, SBOM CycloneDX 1.5, collecte brute avec empreinte SHA-256 ; sources et dates tracées ; données serveur échappées. |
| **Sources** | Cache local, TTL, mode `--offline`, repli sur cache si source injoignable. |
| **Qualité** | 15 tests automatisés, `tester.sh`, scénario de démonstration, modèle de menace. |
