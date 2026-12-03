# check_sec — Modèle de menace et limites assumées

[← Retour au README](../README.md)

## Objectif

Répondre, pour chaque serveur Linux de production, à trois questions — avec des preuves datées :

1. **Le serveur est-il exposé à une vulnérabilité connue ?** (CVE applicables, priorisées par le risque réel)
2. **Les correctifs installés sont-ils réellement actifs ?** (noyau, bibliothèques chargées en mémoire)
3. **Le serveur est-il resté dans l'état validé ?** (intégrité éditeur + écarts par rapport à une référence)

## Choix d'architecture : sans agent, en lecture seule

| Exigence production | Réponse |
|---|---|
| Ne rien installer de permanent | Un script statique de ~200 lignes, relu, propriété root. Pas de démon, pas de tâche planifiée, pas de port ouvert. |
| Contrôle total des commandes | Clé SSH `command=` forcée : la clé ne peut lancer **que** le collecteur, quel que soit ce que le client demande. |
| Moindre privilège | Règle sudo limitée à **un** chemin, **sans argument** (`""`). Le compte `audit` n'a ni mot de passe, ni shell utile. |
| L'outil d'audit ne doit pas devenir une porte d'entrée | `from="IP_bastion"` + `restrict` (ni tunnel, ni pty, ni agent, ni X11). Clé d'hôte vérifiée strictement (`StrictHostKeyChecking=yes`). |
| Aucun impact sur la production | `nice 19`, `ionice idle`, délai max par commande ; vérification d'intégrité désactivable dans le collecteur installé. |
| Aucune fuite de secret | Les empreintes de mots de passe ne quittent jamais le serveur (seul l'état `set/empty/locked` sort). Aucune clé privée lue. |
| Analyse hors production | Bases de CVE, corrélation et rapports sur le bastion uniquement. |

Un test automatisé (`tests/`) vérifie que le collecteur ne contient aucune écriture disque, aucune
commande de modification (`rm`, `mv`, `chmod`, `systemctl restart`…) ni de rafraîchissement de dépôt.

## Ce qui distingue cette approche d'un scanner de versions

| Piège classique | Traitement dans check_sec |
|---|---|
| **Backports** : version « vulnérable » selon la NVD mais déjà corrigée par Debian/Red Hat → faux positifs massifs | Correspondance sur les **avis de la distribution** (DSA/DLA, USN, ALSA/RLSA via OSV), sur le **paquet source**, avec la version de la distribution. |
| **Noyau signé** : les images `linux-image-*` viennent de `linux-signed-*` | Remappage vers le paquet source du noyau (`linux`, `linux-aws`…). Sinon les CVE noyau sont silencieusement manquées. |
| **Correctif installé ≠ correctif actif** | Noyau actif comparé aux noyaux installés ; bibliothèques **supprimées mais encore chargées** (`/proc/*/maps`) → services à redémarrer. |
| **« Critique » n'est pas « urgent »** | Priorisation P1–P4 : exploitation constatée (**CISA KEV**), probabilité d'exploitation (**EPSS**), **exposition réelle** (le paquet a un processus à l'écoute hors localhost), puis CVSS. Règles publiées dans chaque rapport. |
| **CVE présente mais non exploitable** | Déclarations **OpenVEX** (`not_affected` + justification normalisée), avec **date d'expiration** : le constat réapparaît automatiquement. |
| **Référence empoisonnée** : figer un serveur déjà compromis | (1) intégrité vérifiée contre les **empreintes signées de l'éditeur** (`dpkg --verify`, `rpm -Va`) — source de confiance externe ; (2) `checksec baseline` **refuse** de valider un serveur présentant des indicateurs de compromission. |
| **Faux sentiment de sécurité** | Le verdict vert n'est jamais affiché sans la **liste des sources et leur date**, l'empreinte SHA-256 de la collecte, et la mention explicite des **trous de couverture** (source injoignable, logiciels hors paquets, conteneurs, collecte sans root…). |
| **Rapport piégé** par un serveur compromis (XSS dans un nom d'hôte, une ligne cron…) | Toute donnée issue du serveur est échappée ; rapport HTML sans ressource externe. Testé. |

## Indicateurs détectés et rattachement MITRE ATT&CK

| Indicateur | Sans référence | Avec référence | ATT&CK |
|---|:-:|:-:|---|
| Binaire système ≠ empreinte éditeur | ✅ | ✅ | T1554, T1036.005 |
| Compte UID 0 autre que root | ✅ | ✅ | T1136.001, T1078.003 |
| `/etc/ld.so.preload` utilisé | ✅ | ✅ | T1574.006 |
| Exécution depuis la mémoire (memfd) | ✅ | ✅ | T1620 |
| Code chargé depuis /tmp, /dev/shm puis effacé | ✅ | ✅ | T1574.006, T1620 |
| Service réseau hors paquet / depuis répertoire caché | ✅ | ✅ | T1571, T1036.005 |
| Compte ajouté / modifié, membre ajouté à un groupe privilégié | — | ✅ | T1136.001, T1078.003 |
| Règle sudo ajoutée | — | ✅ | T1548.003 |
| Clé SSH autorisée ajoutée | — | ✅ | T1098.004 |
| Tâche cron ajoutée (motif `curl … \| sh`, `/dev/tcp`, base64 → critique) | — | ✅ | T1053.003 |
| Service systemd ajouté ou activé | — | ✅ | T1543.002 |
| Nouveau port à l'écoute | — | ✅ | T1571 |
| PAM ou binaire d'authentification modifié | — | ✅ | T1556.003, T1554 |

## Limites assumées (affichées dans chaque rapport)

1. **0-day et avis non encore publiés** : par construction, aucune base ne les contient.
2. **Confiance dans l'hôte** : la collecte utilise les commandes du serveur. Un rootkit **noyau** peut
   falsifier `ps`, `ss`, `/proc`… La vérification d'intégrité éditeur et les indicateurs croisés
   réduisent ce risque sans l'éliminer. **En cas de doute sérieux : analyse hors ligne d'un
   instantané du disque** depuis une machine saine.
3. **Logiciels hors gestionnaire de paquets** (`/opt`, `/usr/local`, archives Java, conteneurs) :
   listés comme trou de couverture, à traiter par SBOM (Syft) + Grype/Trivy.
4. **RHEL** : les errata AlmaLinux servent d'approximation dans OSV ; la source faisant foi reste
   `dnf updateinfo --security`, également collectée et affichée.
5. **Exploitabilité** : une CVE applicable n'est pas forcément exploitable dans la configuration du
   serveur — c'est l'objet de la priorisation et des déclarations VEX, pas d'une suppression silencieuse.

## Formulation correcte du résultat

> « Au **JJ/MM/AAAA**, selon **OSV (avis Debian), CISA KEV et FIRST EPSS** consultés le **JJ/MM**,
> aucune CVE connue n'est applicable aux **N** paquets inventoriés sur **serveur** ; les correctifs
> installés sont actifs ; aucun écart n'est constaté par rapport à la référence validée le **JJ/MM**
> (collecte `sha256:…`). Non couvert : … »

C'est une affirmation **vérifiable, datée et bornée** — et non une garantie absolue d'absence de faille.
