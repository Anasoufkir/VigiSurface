# Dépannage

[← Retour au README](../README.md)

## Laboratoire Docker

| Symptôme | Cause | Solution |
|---|---|---|
| Double-clic sur `demo.sh` : le fichier s'ouvre dans l'éditeur | C'est un script bash | Windows : `powershell -ExecutionPolicy Bypass -File .\demo.ps1` ; Linux/macOS : `./demo.sh` |
| `./demo.sh` ne fait rien dans PowerShell | PowerShell n'exécute pas bash | Utiliser `demo.ps1` |
| « l'exécution de scripts est désactivée sur ce système » | Politique d'exécution Windows | Lancer via `powershell -ExecutionPolicy Bypass -File .\demo.ps1` |
| « Docker est installé mais ne tourne pas » | Docker Desktop arrêté | Lancer Docker Desktop, attendre « Engine running » |
| `no configuration file provided: not found` | `docker compose` lancé dans un dossier sans fichier Compose | Lancer depuis la racine du dépôt (`compose.yaml`) ou depuis `lab/docker` ; ailleurs : `docker compose -f /opt/check_sec/compose.yaml …` |
| `include` non reconnu à la racine | Compose antérieur à 2.20 | Mettre Docker à jour, ou `docker compose -f lab/docker/docker-compose.yml …` |
| Rien ne s'affiche pendant plusieurs minutes | Première construction (téléchargements) | Patienter ; la progression s'affiche |
| `bash\r: No such file or directory` | Clone Windows ancien, fins de ligne CRLF | `git pull` (corrigé en 1.1.0) ou recloner |
| `La cible n'a pas démarré` | Voir le journal affiché | `docker compose logs target` |
| Verdict ⚪ NON CONCLUANT dans le labo | Pas d'accès Internet aux sources CVE | Normal hors ligne ; vérifier l'accès à `api.osv.dev` |
| Port 22 / réseau 172.28.0.0/24 déjà utilisé | Conflit avec un autre réseau Docker | Modifier `subnet` et les IP dans `docker-compose.yml` |

## Collecte SSH

| Message | Cause | Solution |
|---|---|---|
| `Host key verification failed` | Clé d'hôte absente ou changée | Première fois : `ssh-keyscan HOTE >> ~/.ssh/known_hosts` (vérifier l'empreinte). Si elle a **changé** sans raison : possible usurpation, investiguer. |
| `Permission denied (publickey)` | Clé non installée, mauvaise clé, ou IP du bastion différente du `from=` | Vérifier `-i`, l'IP source vue par le serveur, `~audit/.ssh/authorized_keys` |
| `sudo: a password is required` | Règle sudo absente ou chemin différent | `sudo visudo -cf /etc/sudoers.d/50-checksec-audit` ; relancer `install-on-server.sh` |
| `collecte échouée (ssh code 255)` | Serveur injoignable, DNS, port | `ssh -v -i … audit@HOTE` pour le détail |
| `Collecte incomplète (interrompue)` | Délai dépassé | Augmenter `--timeout`, ou désactiver l'intégrité dans le collecteur (installation.md § 4.4) |
| `Collecte sans privilèges root` | Mode `push` ou sudo non utilisé | Utiliser le mode `forced` avec l'installation serveur |

## Analyse

| Symptôme | Cause | Solution |
|---|---|---|
| ⚪ « CVE non vérifiées pour N paquets » | Sources injoignables depuis le bastion, sans cache | Ouvrir `api.osv.dev`, `www.cisa.gov`, `api.first.org` en HTTPS ; ou alimenter le cache puis `--offline` |
| `Corrélation CVE impossible` | Distribution non prise en charge | Voir la matrice de compatibilité du README |
| Nombreux « fichiers de configuration personnalisés » | Normal sur un serveur configuré | Information seulement ; ils sont suivis par la référence |
| `baseline` refusé | Indicateurs de compromission présents | Investiguer ; `--force --note "…"` seulement après conclusion |
| Un serveur apparaît « hors inventaire » alors qu'il est déclaré | La colonne `hote` ne correspond pas au `hostname` réel | Corriger `hote` (scan-all affiche un avertissement) |
| Un serveur apparaît « audit périmé » | Dernier audit trop ancien | Vérifier la tâche planifiée ; ajuster `--max-age` |

## Tests

```bash
python3 -m unittest discover -s tests -v
```
Un échec doit être signalé avec la sortie complète.
