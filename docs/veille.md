# Veille des vulnérabilités — gratuite et automatique

[← Retour au README](../README.md)

Objectif : être prévenu **uniquement** des failles nouvelles qui touchent **vos** serveurs, ou des produits qui vous
intéressent, sans service payant et sans que vos données quittent votre infrastructure.

## Sommaire

1. [Le principe](#1-le-principe)
2. [Mise en place en 15 minutes](#2-mise-en-place-en-15-minutes)
3. [Choisir le canal de notification (gratuit)](#3-choisir-le-canal-de-notification-gratuit)
4. [Lire une alerte et réagir](#4-lire-une-alerte-et-réagir)
5. [Compléter avec les sources de la communauté](#5-compléter-avec-les-sources-de-la-communauté)
6. [Référence de la commande](#6-référence-de-la-commande)

---

## 1. Le principe

| Tâche planifiée | Fréquence | Ce qu'elle fait | Accède aux serveurs ? |
|---|---|---|:-:|
| `checksec-cron.sh scan` | Hebdomadaire | Audit SSH de tout l'inventaire, nouvelle collecte, vue du périmètre | Oui (lecture seule) |
| `checksec-cron.sh veille` | **Quotidienne** | Réanalyse les dernières collectes avec les sources **du jour** et compare à la veille | **Non** |

Chaque jour, de nouvelles failles sont publiées pour des logiciels déjà installés : la veille les détecte **sans
reconnexion aux serveurs**, à partir de l'inventaire de la dernière collecte.

**Ce qui déclenche une notification**

| Événement | Exemple | Urgent |
|---|---|:-:|
| CVE déjà connue qui entre dans le catalogue **CISA KEV** | « La faille OpenSSH de srv01 est maintenant exploitée » | ✅ |
| Nouvelle faille exploitée (KEV) sur un **produit surveillé**, même absent des serveurs | « Fortinet FortiOS : faille exploitée » | ✅ |
| **Nouvelle CVE** applicable à un serveur | Nouvel avis Debian pour PostgreSQL | ✅ si P1 |
| **Priorité relevée** | P4 → P2 car l'EPSS bondit | ✅ si P1 |
| **EPSS en forte hausse** (+10 points) sans changement de priorité | 12 % → 40 % | |
| **Résolue** | CVE disparue après mise à jour et nouvel audit | |
| **Problème** | Source injoignable, audit trop ancien, aucune collecte | |

**Ce qui ne déclenche rien** : une journée sans changement. Le **lundi**, un message est envoyé même sans changement,
pour prouver que la veille fonctionne (un cron en panne ne prévient personne).

**Le silence n'est jamais pris pour « tout va bien »** : si une source ne répond pas, vous êtes prévenu, et l'état de
référence n'est pas modifié (pas de fausses « nouveautés » le lendemain).

---

## 2. Mise en place en 15 minutes

Prérequis : le bastion est en place et au moins un audit a été fait ([installation.md](installation.md)).

**2.1 Configuration** (secrets compris) dans un fichier lisible par vous seul :
```bash
sudo install -d -m 700 -o "$USER" /etc/checksec
```
```bash
install -m 600 deploy/cron/checksec.env.example /etc/checksec/checksec.env
```
Éditez `/etc/checksec/checksec.env` : dossier du dépôt, inventaire, clé SSH, et **un** canal de notification
(section 3). Les valeurs se mettent entre guillemets. Le lanceur **refuse** de démarrer si ce fichier n'est pas en `600`.

**2.2 Liste des produits à surveiller** (facultatif) :
```bash
cp examples/surveillance.example.txt surveillance.txt
```
Un mot-clé par ligne (éditeur ou produit) : équipements réseau, VPN, logiciels métiers…

**2.3 Premier essai à la main** :
```bash
deploy/cron/checksec-cron.sh veille
```
La première exécution enregistre l'état initial et envoie un résumé (« N CVE applicables, dont P1… »).

**2.4 Journaux** :
```bash
sudo install -d -m 700 -o "$USER" /var/log/checksec
```

**2.5 Planification** — `crontab -e`, puis coller (modèle : `deploy/cron/crontab.example`, adapter le chemin) :
```
47 5 * * 1  /opt/check_sec/deploy/cron/checksec-cron.sh scan   >> /var/log/checksec/scan.log   2>&1
13 7 * * *  /opt/check_sec/deploy/cron/checksec-cron.sh veille >> /var/log/checksec/veille.log 2>&1
```
Audit chaque lundi à 5 h 47, veille chaque jour à 7 h 13.

**Laboratoire Docker** : `docker compose run --rm bastion veille` (depuis `lab/docker`).

---

## 3. Choisir le canal de notification (gratuit)

| Canal | Coût | Confidentialité | Configuration |
|---|---|---|---|
| **E-mail via le SMTP de l'entreprise** | Gratuit | ⭐⭐⭐ reste en interne | `CHECKSEC_MAIL_TO`, `CHECKSEC_SMTP_HOST`, port, TLS, identifiants |
| **Mattermost / Rocket.Chat auto-hébergé** | Gratuit | ⭐⭐⭐ reste en interne | Webhook entrant, format `slack` |
| **Teams** (si l'entreprise l'utilise) | Inclus | ⭐⭐ tenant de l'entreprise | Flux *Workflows* « recevoir une requête webhook », format `teams` |
| **Slack** (offre gratuite) | Gratuit | ⭐ service externe | Webhook entrant, format `slack` |
| **Discord** | Gratuit | ⭐ service externe | Webhook de salon, format `discord` |
| **Messagerie personnelle (Gmail…)** | Gratuit | ⭐ service externe | SMTP `smtp.gmail.com:587` + mot de passe d'application |

> **Attention** : une notification contient le nom du serveur et la faille. Elle quitte le bastion pour le canal choisi.
> Préférez un canal **interne** ; sinon, activez `CHECKSEC_MASQUER="1"` : les noms de serveurs sont remplacés par
> un alias stable (`serveur-80f558`), la correspondance restant visible sur le bastion seulement.

Les secrets (mot de passe SMTP, URL de webhook) se placent **uniquement** dans `/etc/checksec/checksec.env`
(variables `CHECKSEC_SMTP_PASSWORD`, `CHECKSEC_WEBHOOK`) : jamais dans la crontab ni sur la ligne de commande, où
ils seraient visibles dans la liste des processus.

> Les formats `slack`, `discord` et `teams` suivent la documentation publique de ces services ; l'envoi a été testé
> vers un serveur local, pas vers ces services eux-mêmes. Faites un essai (étape 2.3) après configuration.

---

## 4. Lire une alerte et réagir

Exemple de message (données de démonstration, noms masqués) :
```
check_sec — veille du 2099-02-21 — 5 changement(s), dont 2 urgent(s)

[DEVENUE EXPLOITÉE (KEV)] serveur-80f558 · CVE-2099-0003 · openssh 1:9.2p1-2+deb12u1 · P1 · KEV · EPSS 2%
    Corriger : mettre à jour vers 1:9.2p1-2+deb12u3 ou plus récent
    Source : https://osv.dev/vulnerability/DEBIAN-CVE-2099-0003

[PRODUIT SURVEILLÉ — EXPLOITÉE (KEV)] CVE-2099-0999 — Fortinet FortiOS : …
    mot surveillé : « fortinet » · ajoutée au catalogue CISA KEV le 2099-02-21
```

| Étape | Action |
|---|---|
| 1. Qualifier | Ouvrir la source (avis officiel) et le rapport du serveur sur le bastion |
| 2. Prioriser | KEV ou P1 : sous 48 h (zone exposée) — voir les délais de [perimetre.md](perimetre.md#4-cycle-de-pilotage) |
| 3. Corriger | Mettre à jour vers la version indiquée, puis redémarrer le service ou le serveur si nécessaire |
| 4. Sans correctif | Mesure de contournement (désactiver la fonction, filtrer le réseau) + déclaration VEX datée |
| 5. Vérifier | `checksec scan <serveur>` : la CVE doit apparaître comme **RÉSOLUE** dans la veille suivante |

---

## 5. Compléter avec les sources de la communauté

Abonnements gratuits, utiles en complément (ils couvrent aussi ce que check_sec ne voit pas) :

| Source | Abonnement | Intérêt |
|---|---|---|
| Debian | Liste `debian-security-announce` (lists.debian.org) | Chaque avis DSA à sa publication |
| Ubuntu | Liste `ubuntu-security-announce` ou flux RSS des avis USN | Idem pour Ubuntu |
| AlmaLinux / Rocky / RHEL | Errata de chaque distribution, notifications du portail Red Hat | Idem |
| CISA KEV | Abonnement e-mail depuis la page du catalogue | Failles exploitées réellement |
| CERT-FR (ANSSI) | Flux RSS des alertes et avis (cert.ssi.gouv.fr) | Bulletins en français, contexte national |
| oss-security | Liste de diffusion (openwall.com) | Discussions de la communauté, souvent en amont des avis |

Pour une plateforme de suivi complète, les SBOM produits par check_sec (`*.sbom.cdx.json`) s'importent dans
**OWASP Dependency-Track** (open source, auto-hébergé), qui dispose de ses propres notifications.

---

## 6. Référence de la commande

`python3 -m checksec [options globales] veille [options]`

| Option | Rôle |
|---|---|
| `--surveiller FICHIER` | Produits à surveiller (mots-clés) |
| `--masquer-hotes` | Alias à la place des noms de serveurs dans les notifications |
| `--toujours` | Notifier même sans changement |
| `--rapports` | Régénérer aussi les rapports HTML avec les sources du jour |
| `--mail-to`, `--mail-from`, `--smtp-host`, `--smtp-port`, `--smtp-user`, `--smtp-tls` | E-mail (mot de passe : `CHECKSEC_SMTP_PASSWORD`) |
| `--webhook-format slack\|discord\|teams\|json` | Format du webhook (URL : `CHECKSEC_WEBHOOK`) |
| `--etat FICHIER` | État de la veille (défaut : `<reports>/veille/etat.json`, droits 600) |

| Code de sortie | Signification |
|:-:|---|
| 0 | Rien de nouveau |
| 1 | Changements non urgents |
| 2 | Au moins une alerte urgente (KEV, P1) |
| 3 | Problème (source injoignable, aucune collecte, échec d'envoi) |

Chaque résumé est aussi conservé sur le bastion : `<reports>/veille/veille-AAAA-MM-JJ.txt` (droits 600).
