# Utilisation

[← Retour au README](../README.md)

## Sommaire

1. [Commandes](#commandes)
2. [Options globales](#options-globales)
3. [Lire un rapport](#lire-un-rapport)
4. [Priorités des CVE (P1 à P4)](#priorités-des-cve-p1-à-p4)
5. [Catalogue des constats](#catalogue-des-constats)
6. [Exceptions : VEX et acceptations de risque](#exceptions--vex-et-acceptations-de-risque)
7. [Fichiers produits](#fichiers-produits)

---

## Commandes

Toutes les commandes se lancent depuis le dossier `check_sec` du bastion : `python3 -m checksec <commande>`.

| Commande | Rôle | Exemple |
|---|---|---|
| `scan HOTE` | Collecte SSH + analyse + rapport | `scan srv01 -i ~/.ssh/checksec_ed25519` |
| `scan-all INVENTAIRE.csv` | Audite tout un inventaire puis génère la vue du périmètre | `scan-all inventaire.csv -i ~/.ssh/checksec_ed25519` |
| `analyze FICHIER` | Réanalyse une collecte déjà récupérée (ex. après mise à jour des sources) | `analyze reports/srv01-….collect.txt` |
| `baseline FICHIER` | Valide une collecte comme référence | `baseline reports/srv01-….collect.txt --note "SEC-12"` |
| `perimetre` | Vue consolidée à partir des rapports existants | `perimetre --inventaire inventaire.csv` |
| `veille` | Nouvelles failles uniquement, sans accès aux serveurs, avec notification ([détail](veille.md)) | `veille --surveiller surveillance.txt --mail-to secu@exemple.fr` |

**Options de `scan` / `scan-all`**

| Option | Défaut | Rôle |
|---|---|---|
| `--user` | `audit` | Compte SSH |
| `--port` | `22` | Port SSH |
| `-i`, `--identity` | — | Clé privée du bastion |
| `--mode` | `forced` | `forced` : clé restreinte côté serveur ; `push` : script envoyé par stdin, sans sudo |
| `--timeout` | `900` | Délai maximal de la collecte (secondes) |
| `--max-age` (`scan-all`, `perimetre`) | `8` | Âge en jours au-delà duquel un audit est « périmé » |

**Options de `baseline`** : `--note` (justification, recommandée), `--force` (valider malgré des indicateurs — à éviter).

## Options globales

À placer **avant** la commande : `python3 -m checksec --offline scan srv01`.

| Option | Défaut | Rôle |
|---|---|---|
| `--out` | `reports` | Dossier des rapports |
| `--baseline-dir` | `baselines` | Dossier des références |
| `--cache-dir` | `~/.cache/checksec` | Cache des sources OSV / KEV / EPSS |
| `--offline` | — | N'utiliser que le cache (bastion sans Internet) |
| `--vex` | — | Fichier OpenVEX |
| `--accept` | — | Fichier d'acceptations de risque |
| `--version` | — | Affiche la version |

Côté serveur, la vérification d'intégrité (`dpkg --verify` / `rpm -Va`) se désactive dans le collecteur installé
(voir [installation.md](installation.md#4-étape-2--préparer-chaque-serveur), § 4.4).

---

## Lire un rapport

Ordre de lecture recommandé :

| Section | Que faire |
|---|---|
| **Verdict** | 🔴 : arrêter, lire *Indicateurs de compromission*, ne rien redémarrer ni « réparer » avant investigation. 🟠 : planifier les corrections. ⚪ : rétablir la vérification manquante. 🟢 : rien. |
| **Couverture incomplète** (encadré) | Liste ce qui n'a pas pu être vérifié. Un 🟢 n'est affiché que si cette liste est vide. |
| **Indicateurs de compromission** | Constats graves *même sans référence* : binaire ≠ éditeur, UID 0, ld.so.preload, exécution en mémoire, implant dans /tmp, service caché. |
| **Écarts par rapport à la référence** | Tout ce qui a changé depuis la validation. Légitime → revalider la référence ; inexpliqué → investiguer. |
| **Correctifs installés mais non actifs** | Redémarrer le serveur ou les services cités : le correctif est sur le disque, pas en mémoire. |
| **Vulnérabilités** | Traiter par priorité P1 → P4 (voir ci-dessous). La colonne *Corrigé en* donne la version à installer. |
| **Configuration à risque** | Durcissement SSH, comptes sans mot de passe. |
| **Sources et traçabilité** | Sources consultées, organisme qui les publie et date des données, empreinte de la collecte, référence utilisée : à citer dans un compte rendu. Chaque CVE renvoie vers son avis officiel ([détail](sources-et-confidentialite.md)). |
| **Confidentialité** | Rappel de ce qui a été envoyé aux sources publiques et de ce qui ne quitte jamais le bastion. |

Chaque constat a une **clé** (ex. `hardening:sshd:permitrootlogin`) utilisable dans les acceptations de risque.

---

## Priorités des CVE (P1 à P4)

| Priorité | Règle (la première qui s'applique) | Délai de correction suggéré |
|:-:|---|---|
| **P1** | Exploitée activement (CISA KEV) | 48 h |
| **P1** | Service exposé sur le réseau **et** (EPSS ≥ 10 % ou CVSS ≥ 7) | 48 h |
| **P2** | EPSS ≥ 10 % ou CVSS ≥ 9 | 7 jours |
| **P3** | CVSS ≥ 7 ou service exposé | 30 jours |
| **P4** | Autres CVE applicables | Cycle normal de mises à jour |

- **KEV** : catalogue CISA des vulnérabilités dont l'exploitation est constatée.
- **EPSS** : probabilité d'exploitation dans les 30 jours (FIRST).
- **Exposé** : un processus du paquet écoute sur une adresse autre que localhost.
- Les délais sont des suggestions à ajuster à votre politique (voir [perimetre.md](perimetre.md#4-cycle-de-pilotage)).

---

## Catalogue des constats

| Catégorie | Exemples | Effet sur le verdict |
|---|---|---|
| `compromise` | Binaire modifié, UID 0, ld.so.preload, memfd, bibliothèque depuis /tmp, service réseau caché | 🔴 |
| `drift` | Compte, clé SSH, règle sudo, cron, service systemd, port, fichier critique ajouté ou modifié | 🔴 si élevé/critique, sinon 🟠 |
| `vuln` | CVE applicable | 🟠 |
| `patch` | Noyau non actif, service sur bibliothèque supprimée, redémarrage requis | 🟠 |
| `hardening` | `PermitRootLogin yes`, compte sans mot de passe | 🟠 si moyen ou plus |
| `coverage` | Source indisponible, collecte sans root, logiciels hors paquets, conteneurs | ⚪ si bloquant |

Correspondances MITRE ATT&CK : voir [modele-de-menace.md](modele-de-menace.md#indicateurs-détectés-et-rattachement-mitre-attck).

---

## Exceptions : VEX et acceptations de risque

Une exception **n'efface pas** un constat : il reste visible dans la section *Exceptions appliquées*, avec sa
justification, et **réapparaît automatiquement** à l'expiration.

**CVE non applicable → OpenVEX** (`--vex fichier.json`, modèle : `examples/vex.example.json`)

| Champ | Valeurs |
|---|---|
| `status` | `not_affected`, `fixed` (masquent) · `affected`, `under_investigation` (annotent) |
| `justification` (obligatoire pour `not_affected`) | `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist` |
| `products` | `pkg:deb/debian/curl`, nom de paquet, nom d'hôte, ou absent (tous) |
| `expires` | Date `AAAA-MM-JJ` (recommandé) |

**Autre constat → acceptation de risque** (`--accept fichier.json`, modèle : `examples/exceptions.example.json`)

| Champ | Obligatoire | Description |
|---|:-:|---|
| `key` | ✅ | Clé du constat (suffixe `*` accepté : `hardening:sshd:*`) |
| `justification` | ✅ | Raison, ticket |
| `by` | ✅ | Responsable de l'acceptation |
| `host` | | Serveur concerné (défaut : tous) |
| `expires` | | Date d'expiration (fortement recommandé) |

---

## Fichiers produits

Dans `--out` (défaut `reports/`), pour chaque audit `HOTE-AAAAMMJJTHHMMSSZ` :

| Fichier | Contenu | Usage |
|---|---|---|
| `.html` | Rapport autonome, clair/sombre, lisible sur mobile | Lecture, partage |
| `.json` | Résultat complet (constats, exposition, accès, sources) | SIEM, tableau de bord, vue du périmètre |
| `.sbom.cdx.json` | Inventaire logiciel CycloneDX 1.5 | Dependency-Track, Grype, recherche d'un composant |
| `.collect.txt` | Collecte brute ; son SHA-256 figure dans le rapport | Preuve, réanalyse, référence |

Vue du périmètre : `perimetre-<date>.html`, `.csv` (Excel), `.json`.
