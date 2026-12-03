# Tracer et piloter le périmètre de sécurité

[← Retour au README](../README.md)

> **Le périmètre de sécurité**, c'est l'ensemble de ce que vous devez protéger *et* de ce qu'un attaquant peut
> atteindre : les serveurs, ce qu'ils exposent, et qui peut y accéder. On ne protège pas ce qu'on ne connaît pas :
> la première vulnérabilité d'un parc est souvent le serveur oublié.

Cette méthode utilise check_sec en quatre temps : **déclarer → mesurer → comparer → piloter**.

## Sommaire

1. [Déclarer : l'inventaire de référence](#1-déclarer--linventaire-de-référence)
2. [Mesurer : auditer tout le parc](#2-mesurer--auditer-tout-le-parc)
3. [Comparer : lire la vue du périmètre](#3-comparer--lire-la-vue-du-périmètre)
4. [Cycle de pilotage](#4-cycle-de-pilotage)
5. [Indicateurs à suivre](#5-indicateurs-à-suivre)
6. [Gouvernance](#6-gouvernance)
7. [Cas d'usage concrets](#7-cas-dusage-concrets)
8. [Ce que check_sec ne couvre pas](#8-ce-que-check_sec-ne-couvre-pas)

---

## 1. Déclarer : l'inventaire de référence

L'inventaire (`inventaire.csv`, modèle dans `examples/`) décrit **ce qui devrait exister**. Chaque serveur reçoit :

**Une zone** — d'où il est atteignable. Proposition :

| Zone | Atteignable depuis | Exigence |
|---|---|---|
| **Internet** | N'importe qui | Exposition minimale, P1 corrigées sous 48 h, audit hebdomadaire |
| **DMZ** | Internet via reverse-proxy / pare-feu | Idem Internet |
| **Interne** | Réseau de l'entreprise | Audit hebdomadaire, P1 sous 7 jours |
| **Admin** | Équipe d'administration uniquement (bastions, supervision, sauvegarde) | **Critique** : sa compromission donne accès à tout le reste |

**Une criticité** — impact d'une compromission (données, service rendu, rebond possible) :
`critique`, `haute`, `moyenne`, `basse`.

**Un propriétaire** — l'équipe qui corrige. Un serveur sans propriétaire n'est jamais corrigé.

> Astuce : commencez par les serveurs **Internet / DMZ** et **admin** ; ce sont eux qui définissent votre frontière.

---

## 2. Mesurer : auditer tout le parc

```bash
python3 -m checksec scan-all inventaire.csv -i ~/.ssh/checksec_ed25519
```

Pour chaque serveur : collecte SSH en lecture seule, rapport détaillé ; puis génération de
`reports/perimetre-<date>.html` (+ `.csv` pour Excel, + `.json`).

Pour régénérer la vue sans relancer les audits :
```bash
python3 -m checksec perimetre --inventaire inventaire.csv
```

---

## 3. Comparer : lire la vue du périmètre

![Vue du périmètre](images/perimetre.png)

### 3.1 Les indicateurs du haut

| Indicateur | Lecture | Objectif |
|---|---|---|
| **Couverture** | Serveurs inventoriés audités récemment / serveurs inventoriés | 100 % |
| **Écart suspect** | Serveurs en 🔴 | 0 — chacun est un incident potentiel |
| **CVE priorité 1** | Somme des P1 (dont KEV) | 0 au-delà du délai |
| **Jamais audités / audits périmés** | Angle mort du périmètre | 0 |
| **Hors inventaire** | Serveurs audités mais non déclarés | 0 |
| **Services exposés** | Nombre total de services écoutant hors localhost | Le plus bas possible, chacun justifié |

### 3.2 Le tableau des serveurs — trié par urgence

| Statut | Signification | Action |
|---|---|---|
| 🔴 Écart suspect | Indicateur de compromission ou écart non validé | Investigation immédiate (voir rapport) |
| ⛔ Jamais audité | Déclaré mais aucun rapport | Installer l'accès d'audit — **angle mort** |
| ⌛ Audit périmé | Dernier audit plus ancien que `--max-age` | Vérifier la planification et l'accès SSH |
| ⚪ Non concluant | Vérification essentielle manquante | Rétablir l'accès aux sources ou la collecte root |
| 🟠 À corriger | CVE, correctifs inactifs, configuration | Corriger selon les délais |
| ❓ Hors inventaire | Audité mais non déclaré | **Rattacher à un propriétaire ou décommissionner** |
| 🟢 Conforme | Rien à signaler, couverture complète | — |

### 3.3 La matrice d'exposition — *qu'est-ce qui est ouvert, où ?*

Une ligne par port à l'écoute hors localhost, avec les serveurs concernés.

- Confrontez-la à la **politique de flux** (règles de pare-feu) : tout service non justifié doit être fermé ou
  restreint à localhost.
- Un port présent sur **un seul** serveur alors qu'il devrait être sur tous (ou l'inverse) signale une dérive de
  configuration.
- Un port inhabituel (4444, 31337, 1337, ports hauts) sur un serveur non prévu pour : à investiguer.
- Base de données, cache, file de messages exposés hors localhost : à justifier systématiquement.

### 3.4 La matrice des accès — *qui peut entrer, et jusqu'où ?*

Une ligne par identité (compte, groupe) qui détient une clé SSH, une règle sudo, un groupe privilégié ou l'UID 0.

- **Rayon d'impact** : une identité présente sur tous les serveurs est la cible la plus rentable pour un attaquant.
  Les comptes partagés et les clés communes à tout le parc sont à réduire.
- Toute **clé SSH sans propriétaire identifiable** doit être retirée.
- `sudo NOPASSWD: ALL` : à réserver à des comptes techniques justifiés.
- **UID 0** autre que `root` : toujours anormal.
- Comparez avec la liste RH / annuaire : les départs doivent avoir disparu de la matrice.

---

## 4. Cycle de pilotage

```
     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐     ┌──────────────┐
     │  DÉCLARER   │ ──▶ │   MESURER   │ ──▶ │   TRIER     │ ──▶ │   CORRIGER   │
     │ inventaire  │     │  scan-all   │     │ vue périm.  │     │ propriétaire │
     └─────────────┘     └─────────────┘     └─────────────┘     └──────┬───────┘
            ▲                                                           │
            └──────────── revalider la référence / l'inventaire ◀───────┘
```

| Fréquence | Action | Responsable suggéré |
|---|---|---|
| **Hebdomadaire** (cron) | `scan-all` ; traitement des 🔴 et des P1 | Sécurité |
| **Après chaque changement** | Audit du serveur, revalidation de la référence | Équipe propriétaire |
| **Mensuelle** | Revue de la vue du périmètre : couverture, hors inventaire, matrices d'exposition et d'accès, exceptions arrivant à expiration | Sécurité + propriétaires |
| **Trimestrielle** | Revue de l'inventaire (zones, criticités) et de la politique de délais | RSSI / responsable infra |

**Délais de correction suggérés** (à adapter et faire valider) :

| | Zone Internet / DMZ / Admin | Zone interne |
|---|---|---|
| 🔴 Écart suspect | Immédiat | Immédiat |
| P1 | 48 h | 7 jours |
| P2 | 7 jours | 30 jours |
| P3 | 30 jours | 90 jours |
| Correctif non actif | Prochaine fenêtre de maintenance | Prochaine fenêtre |

---

## 5. Indicateurs à suivre

À reporter chaque mois (le `.csv` du périmètre s'ouvre directement dans Excel) :

| Indicateur | Calcul | Cible |
|---|---|---|
| Couverture du périmètre | audités récents / inventoriés | 100 % |
| Serveurs hors inventaire | nombre de ❓ | 0 |
| Serveurs conformes | 🟢 / audités | en hausse |
| CVE P1 ouvertes | somme des P1 | 0 hors délai |
| Délai moyen de correction P1 | date de disparition − date d'apparition | ≤ délai cible |
| Services exposés | total de la matrice d'exposition | en baisse, tous justifiés |
| Identités à large rayon | identités présentes sur > 50 % des serveurs | en baisse |
| Exceptions actives | VEX + acceptations non expirées | maîtrisé, toutes datées |
| Serveurs sans référence | rapports « sans référence » | 0 |

Les rapports JSON successifs (conservés dans `reports/`) permettent de reconstituer l'historique.

---

## 6. Gouvernance

| Sujet | Règle recommandée |
|---|---|
| **Accès d'audit** | La clé du bastion est un actif sensible : bastion durci, clé lisible par un seul compte, rotation annuelle. |
| **Références** | Validées uniquement par l'équipe propriétaire, avec `--note` (ticket). Jamais sur un serveur en 🔴. |
| **Exceptions** | Toujours une justification, un auteur, **une date d'expiration** ; revue mensuelle. |
| **Rapports** | Contiennent la liste des comptes, ports et clés : à stocker avec un accès restreint. |
| **Incident** | Un 🔴 inexpliqué déclenche la procédure d'incident ; conserver le `.collect.txt` (empreinte SHA-256 dans le rapport) comme élément de preuve. |

---

## 7. Cas d'usage concrets

**Une nouvelle faille critique est publiée** (ex. dans OpenSSL) — *où sommes-nous exposés ?*
1. `python3 -m checksec scan-all inventaire.csv -i …` : la corrélation OSV inclut les nouveaux avis.
2. Ou, sans relancer les collectes, rechercher le composant dans les inventaires logiciels :
   ```bash
   grep -l '"name": "libssl3"' reports/*.sbom.cdx.json
   ```

**Un serveur inconnu apparaît** (❓ Hors inventaire) — identifier son propriétaire (rapport : rôle des services,
comptes), puis l'ajouter à l'inventaire ou le décommissionner.

**Départ d'un administrateur** — rechercher son identité dans la matrice des accès, retirer clés et droits sur chaque
serveur listé, relancer `scan-all`, revalider les références.

**Audit ou contrôle externe** — fournir la vue du périmètre (couverture, exposition, accès) et, par serveur, le rapport
avec ses sources datées et l'empreinte de la collecte.

---

## 8. Ce que check_sec ne couvre pas

À traiter avec des outils complémentaires pour un périmètre complet :

| Hors champ | Outil complémentaire suggéré |
|---|---|
| Équipements réseau (pare-feu, routeurs, commutateurs) | Revue de configuration, outil du constructeur |
| Serveurs Windows | Outils dédiés (inventaire et correctifs Windows) |
| Images de conteneurs | Trivy, Grype (en CI ou sur le registre) |
| Configuration cloud (IAM, buckets, groupes de sécurité) | Outils CSPM du fournisseur |
| Vulnérabilités applicatives (code, web) | Tests d'intrusion, analyse de code |
| Découverte réseau des serveurs non inventoriés | Scan réseau autorisé (nmap) pour alimenter l'inventaire |
| Rootkit noyau capable de falsifier la collecte | Analyse hors ligne d'un instantané disque |

Voir aussi les limites détaillées : [modele-de-menace.md](modele-de-menace.md#limites-assumées-affichées-dans-chaque-rapport).
