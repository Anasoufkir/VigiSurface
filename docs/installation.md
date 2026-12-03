# Installation et mise en place

[← Retour au README](../README.md)

## Sommaire

1. [Vue d'ensemble](#1-vue-densemble)
2. [Étape 0 — Tester dans le laboratoire](#2-étape-0--tester-dans-le-laboratoire)
3. [Étape 1 — Préparer le bastion](#3-étape-1--préparer-le-bastion)
4. [Étape 2 — Préparer chaque serveur](#4-étape-2--préparer-chaque-serveur)
5. [Étape 3 — Premier audit](#5-étape-3--premier-audit)
6. [Étape 4 — Valider la référence](#6-étape-4--valider-la-référence)
7. [Étape 5 — Auditer tout le parc et planifier](#7-étape-5--auditer-tout-le-parc-et-planifier)
8. [Mettre à jour](#mettre-à-jour)
9. [Retirer check_sec d'un serveur](#9-retirer-check_sec-dun-serveur)
10. [Mode sans installation](#10-mode-sans-installation)

---

## 1. Vue d'ensemble

| Rôle | Machine | Ce qui y est installé |
|---|---|---|
| **Bastion** | Une machine Linux d'administration (VM, ou WSL sous Windows pour un essai) | Le dépôt check_sec, Python ≥ 3.8, client `ssh`. Rapports, références et cache y sont stockés, lisibles par le seul compte qui lance l'audit ([confidentialité](sources-et-confidentialite.md#5-qui-peut-lire-les-résultats)). |
| **Serveur audité** | Chaque serveur Linux du périmètre | Un compte `audit`, le collecteur `/usr/local/sbin/audit-collect`, une règle sudo, une clé SSH restreinte. **Aucun démon, aucune dépendance.** |

**Flux réseau à ouvrir**

| Source | Destination | Port | Usage |
|---|---|---|---|
| Bastion | Serveurs audités | TCP 22 (ou port SSH) | Collecte |
| Bastion | `api.osv.dev`, `www.cisa.gov`, `api.first.org` | TCP 443 | Sources de vulnérabilités (sans elles : verdict ⚪ NON CONCLUANT) |

Les serveurs audités n'ont **besoin d'aucun accès Internet**.

---

## 2. Étape 0 — Tester dans le laboratoire

Avant tout serveur réel, déroulez le scénario complet dans Docker (bastion + cible Debian 12) :

| Système | Commande (depuis `check_sec/lab/docker`) |
|---|---|
| Windows (PowerShell) | `powershell -ExecutionPolicy Bypass -File .\demo.ps1` |
| Linux / macOS | `./demo.sh` |

Le scénario : vérifications → construction (3 à 10 min la première fois) → scan → référence → compromission simulée →
nouveau scan (🔴 attendu) → vue du périmètre. Nettoyage : `-Clean` / `--clean`.

Commandes unitaires du laboratoire (depuis `lab/docker`) :

| Commande | Effet |
|---|---|
| `docker compose up -d` | Démarre la cible seule |
| `docker compose run --rm bastion scan` | Audite la cible |
| `docker compose run --rm bastion baseline "motif"` | Valide la dernière collecte comme référence |
| `docker compose exec -T target /lab/compromise.sh` | Simule une compromission (inoffensive) |
| `docker compose run --rm bastion scan-all` | Audite tout l'inventaire du labo |
| `docker compose run --rm bastion perimetre` | Vue du périmètre |

---

## 3. Étape 1 — Préparer le bastion

**3.1 Récupérer check_sec**
```bash
git clone https://github.com/Anasoufkir/check_sec.git
```
```bash
cd check_sec && ./tester.sh
```
`tester.sh` doit afficher `OK` pour les tests et générer un rapport de démonstration.

**3.2 Créer la clé dédiée à l'audit** (sans phrase de passe, car utilisée par une tâche planifiée — elle ne permet
*que* de lancer le collecteur, depuis *cette* IP)
```bash
ssh-keygen -t ed25519 -f ~/.ssh/checksec_ed25519 -N '' -C checksec-bastion
```

**3.3 Noter l'IP du bastion** vue par les serveurs (`ip -4 addr`) : elle sera inscrite dans la restriction `from=`.

---

## 4. Étape 2 — Préparer chaque serveur

**4.1 Copier** sur le serveur le dossier `deploy/`, le dossier `collector/` et la clé **publique** `checksec_ed25519.pub`.

**4.2 Relire** `deploy/install-on-server.sh` (≈ 50 lignes) — c'est la seule modification apportée au serveur.

**4.3 Exécuter** (remplacer `10.0.0.5` par l'IP du bastion) :
```bash
sudo ./deploy/install-on-server.sh "$(cat checksec_ed25519.pub)" 10.0.0.5
```

**Ce que fait le script, et pourquoi**

| Élément créé | Valeur | Raison |
|---|---|---|
| Compte `audit` | système, mot de passe `*` (inutilisable) | Connexion par clé uniquement |
| `/usr/local/sbin/audit-collect` | `root:root`, `0755` | Le compte audit peut l'exécuter mais **pas le modifier** |
| `/etc/sudoers.d/50-checksec-audit` | `audit ALL=(root) NOPASSWD: /usr/local/sbin/audit-collect ""` | Une seule commande, **aucun argument** possible ; validé par `visudo -c` |
| `~audit/.ssh/authorized_keys` | `from="IP",command="sudo -n /usr/local/sbin/audit-collect",restrict <clé>` | Clé utilisable **uniquement** depuis le bastion, **uniquement** pour le collecteur ; ni shell, ni tunnel, ni pty |

L'empreinte SHA-256 du collecteur installé est affichée : conservez-la pour vérifier plus tard qu'il n'a pas été altéré.

**4.4 Option** : si la vérification d'intégrité (`dpkg --verify` / `rpm -Va`) est trop lourde pour un serveur très
chargé, remplacez dans `/usr/local/sbin/audit-collect` la ligne `INTEGRITY="${CHECKSEC_INTEGRITY:-1}"` par
`INTEGRITY=0`. Une variable d'environnement ne suffit pas : la règle sudo les efface volontairement (`env_reset`).
La couverture réduite est signalée dans le rapport.

---

## 5. Étape 3 — Premier audit

**5.1 Enregistrer la clé d'hôte du serveur** (vérification stricte ensuite : toute usurpation fera échouer la collecte)
```bash
ssh-keyscan srv01 >> ~/.ssh/known_hosts
```
Comparez l'empreinte affichée par `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` sur le serveur.

**5.2 Lancer l'audit**
```bash
python3 -m checksec scan srv01 --user audit -i ~/.ssh/checksec_ed25519
```

**5.3 Lire le rapport** `reports/srv01-<date>.html` — voir [utilisation.md](utilisation.md#lire-un-rapport).

---

## 6. Étape 4 — Valider la référence

Quand le serveur est jugé sain (rapport sans 🔴, écarts expliqués), figez son état :
```bash
python3 -m checksec baseline reports/srv01-<date>.collect.txt --note "Validation initiale — ticket SEC-12"
```

- La référence est enregistrée dans `baselines/srv01.json`.
- check_sec **refuse** de valider un serveur présentant des indicateurs de compromission (`--force` existe, à
  n'utiliser qu'après investigation, avec une note).
- **Après chaque changement légitime** (nouveau compte, nouveau service…), relancez un audit puis revalidez la
  référence : c'est ce qui rend chaque écart futur significatif.

---

## 7. Étape 5 — Auditer tout le parc et planifier

**7.1 Créer l'inventaire** à partir de `examples/inventaire.example.csv` (modifiable dans Excel, séparateur `;`) :

| Colonne | Obligatoire | Description |
|---|:-:|---|
| `hote` | ✅ | Nom renvoyé par `hostname` sur le serveur (sert au rapprochement avec les rapports) |
| `adresse` | | Nom DNS ou IP pour SSH (défaut : `hote`) |
| `zone` | | Internet, DMZ, interne, admin… |
| `criticite` | | critique, haute, moyenne, basse |
| `proprietaire` | | Équipe responsable |
| `role` | | Fonction du serveur |
| `utilisateur` | | Compte SSH (défaut : `audit`) |
| `port` | | Port SSH (défaut : 22) |

**7.2 Auditer tout l'inventaire**
```bash
python3 -m checksec scan-all inventaire.csv -i ~/.ssh/checksec_ed25519
```
Chaque serveur est audité, les échecs sont listés sans interrompre la suite, puis la vue du périmètre
`reports/perimetre-<date>.html` est générée (avec un `.csv` pour Excel).

**7.3 Planifier** (exemple : chaque lundi à 6 h 12, sur le bastion — `crontab -e`) :
```
12 6 * * 1  cd /opt/check_sec && python3 -m checksec scan-all inventaire.csv -i /home/admin/.ssh/checksec_ed25519 >> /var/log/checksec.log 2>&1
```

| Code de sortie de `scan-all` | Signification |
|:-:|---|
| 0 | Tous conformes |
| 1 | Au moins un serveur à corriger ou non concluant |
| 2 | Au moins un serveur en écart suspect |
| 3 | Au moins une collecte a échoué |

---

## Mettre à jour

| Composant | Procédure |
|---|---|
| **Analyseur** (bastion) | `git pull` dans le dossier check_sec, puis `./tester.sh` |
| **Collecteur** (serveurs) | Uniquement si la colonne *Collecteur* du [CHANGELOG](../CHANGELOG.md) change : relancer `install-on-server.sh` (idempotent) |
| **Sources CVE** | Automatique (cache rafraîchi toutes les 24 h) |

---

## 9. Retirer check_sec d'un serveur

```bash
sudo ./deploy/uninstall-on-server.sh
```
Supprime la règle sudo, le collecteur et le compte `audit` (avec sa clé). Rien d'autre n'avait été modifié.

---

## 10. Mode sans installation

Pour un audit ponctuel sans rien déposer sur le serveur, avec votre propre compte :
```bash
python3 -m checksec scan srv01 --user moncompte --mode push
```
Le collecteur est envoyé par l'entrée standard et exécuté **sans sudo**. Couverture réduite (processus des autres
comptes, sudoers, clés SSH, configuration sshd, intégrité) — le rapport le signale et le verdict ne peut pas être 🟢.
