# check_sec

**Audit de sécurité sans agent pour serveurs Linux de production** — via SSH, en lecture seule.

Pour chaque serveur, check_sec répond avec des preuves datées à trois questions :

| Question | Comment |
|---|---|
| Une CVE connue est-elle applicable ? | Inventaire des paquets → avis **de la distribution** (OSV : Debian, Ubuntu, Alma, Rocky) → priorisation **KEV / EPSS / exposition réseau / CVSS** |
| Les correctifs sont-ils réellement actifs ? | Noyau actif vs installé, processus utilisant des bibliothèques remplacées, redémarrage requis |
| Le serveur est-il resté sain ? | Intégrité vs **empreintes signées de l'éditeur** + écarts vs **référence validée** (comptes, sudo, clés SSH, cron, systemd, ports, fichiers critiques), rattachés à **MITRE ATT&CK** |

Verdict : 🟢 **CONFORME** · 🟠 **À CORRIGER** · 🔴 **ÉCART SUSPECT** · ⚪ **NON CONCLUANT** (une vérification essentielle a manqué) — toujours accompagné des sources, de leur date
et de ce qui n'a **pas** pu être vérifié. Voir [docs/modele-de-menace.md](docs/modele-de-menace.md).

```
[Bastion]  python3 -m checksec scan srv01
   │  SSH (clé restreinte : IP du bastion + commande forcée)
   ▼
[srv01]  sudo /usr/local/sbin/audit-collect   ← lecture seule, nice/ionice, rien écrit, aucun secret
   │  texte brut (sections)
   ▼
[Bastion]  corrélation OSV + KEV + EPSS · référence · VEX → rapport HTML + JSON + SBOM CycloneDX
```

## Démarrage rapide

**Aucune dépendance** : Python ≥ 3.8 sur le bastion, bash + coreutils sur le serveur.

```bash
./tester.sh
```
Lance les tests automatisés et génère un rapport de démonstration dans `reports/`.
Avec `--local` (ou `sudo ./tester.sh --local` pour une couverture complète), audite aussi la machine Linux courante.

```bash
python3 -m checksec.demo examples
```
Génère un rapport de démonstration (serveur et CVE **fictifs**) dans `examples/`. Exemple déjà généré : [examples/rapport-demo.html](examples/rapport-demo.html).

```bash
python3 -m unittest discover -s tests -v
```

## Mise en place sur un serveur de production

**1. Sur le bastion** — créer une clé dédiée :
```bash
ssh-keygen -t ed25519 -f ~/.ssh/checksec_ed25519 -N '' -C checksec-bastion
```

**2. Sur le serveur** — relire puis exécuter une seule fois (`deploy/install-on-server.sh`) :
```bash
sudo ./deploy/install-on-server.sh "$(cat checksec_ed25519.pub)" 10.0.0.5
```
Ce script crée un compte `audit` verrouillé, installe le collecteur en `root:root 0755`, ajoute **une** règle sudo
(`audit ALL=(root) NOPASSWD: /usr/local/sbin/audit-collect ""`, sans argument possible) et une clé
`from="10.0.0.5",command="sudo -n /usr/local/sbin/audit-collect",restrict`.
Retrait complet : `deploy/uninstall-on-server.sh`.

**3. Sur le bastion** — enregistrer la clé d'hôte (vérification stricte), puis scanner :
```bash
ssh-keyscan srv01 >> ~/.ssh/known_hosts
```
```bash
python3 -m checksec scan srv01 --user audit -i ~/.ssh/checksec_ed25519
```

**4. Valider la référence** une fois le serveur jugé sain (refusé s'il présente des indicateurs de compromission) :
```bash
python3 -m checksec baseline reports/srv01-<horodatage>.collect.txt --note "Validation post-installation, ticket SEC-12"
```

Les scans suivants signalent alors tout écart. Après un changement légitime, revalider la référence.

### Mode sans installation (couverture réduite)
```bash
python3 -m checksec scan srv01 --user monuser --mode push
```
Le collecteur est envoyé par stdin et exécuté **sans sudo** : rien n'est déposé sur le serveur, mais processus des
autres comptes, sudoers, clés SSH, configuration sshd et intégrité sont partiellement invisibles — le rapport le signale.

## Exceptions gouvernées

- **CVE non applicable** → déclaration [OpenVEX](https://openvex.dev) (`--vex`), justification normalisée obligatoire :
  [examples/vex.example.json](examples/vex.example.json)
- **Risque accepté** (autres constats) → `--accept` : clé du constat, justification, auteur, **date d'expiration** :
  [examples/exceptions.example.json](examples/exceptions.example.json)

Une exception expirée cesse de s'appliquer : le constat réapparaît.

## Sorties

| Fichier | Contenu |
|---|---|
| `*.html` | Rapport autonome (aucune ressource externe), clair/sombre, lisible sur mobile |
| `*.json` | Résultat complet, exploitable par un SIEM ou un tableau de bord |
| `*.sbom.cdx.json` | Inventaire logiciel CycloneDX 1.5 (réutilisable par Dependency-Track, Grype…) |
| `*.collect.txt` | Collecte brute — preuve ; son SHA-256 figure dans le rapport |

Code de sortie : `0` conforme · `1` à corriger ou non concluant · `2` écart suspect · `3` erreur — utilisable en cron ou en CI.

## Options utiles

| Option | Rôle |
|---|---|
| `--offline` | N'utiliser que le cache local des sources (bastion isolé d'Internet) |
| `--cache-dir` | Cache OSV/KEV/EPSS (défaut `~/.cache/checksec`) |
| `CHECKSEC_INTEGRITY=0` | Côté serveur : sauter `dpkg --verify` / `rpm -Va` (IO plus lourdes) |

Accès réseau requis **depuis le bastion uniquement** : `api.osv.dev`, `www.cisa.gov`, `api.first.org`.

## Laboratoire Docker (recommandé pour tester)

Un bastion et une cible Debian 12 configurée **exactement comme en production** (compte `audit`, clé SSH
`from=`/`command=`, sudo limité au collecteur, clé d'hôte vérifiée strictement). Prérequis : Docker + Docker Compose.

```bash
cd lab/docker && ./demo.sh
```

Le scénario enchaîne : scan SSH → validation de la référence → compromission simulée (inoffensive) → nouveau scan.
Résultat attendu : 🔴 **ÉCART SUSPECT** avec, entre autres, binaire modifié, compte UID 0 caché, implant à l'écoute
depuis un répertoire caché, code chargé depuis /var/tmp puis effacé, cron `curl | bash`, clé SSH et règle sudo ajoutées.
Rapports HTML dans `lab/docker/reports/`. Nettoyage : `./demo.sh --clean`.

**Sous Windows** (PowerShell, avec Docker Desktop démarré) :
```powershell
cd lab\docker
```
```powershell
powershell -ExecutionPolicy Bypass -File .\demo.ps1
```
Le dernier rapport s'ouvre automatiquement dans le navigateur. Nettoyage : ajouter `-Clean`.

Commandes à l'unité :
```bash
docker compose run --rm bastion scan
```
```bash
docker compose run --rm bastion baseline "motif de validation"
```

Pour une VM plutôt que des conteneurs : `lab/make-lab-vulnerable.sh` (VM Debian 12 **jetable** uniquement).

## Structure

```
collector/audit-collect.sh   collecteur lecture seule (seul code exécuté sur le serveur)
checksec/                    analyseur (bastion) : feeds, vulns, checks, baseline, exceptions, report, cli
deploy/                      installation / retrait sur le serveur audité
docs/modele-de-menace.md     choix, couverture, limites
lab/docker/                  laboratoire bastion + cible (Docker Compose)
lab/make-lab-vulnerable.sh   variante VM
tests/                       tests automatisés
```
