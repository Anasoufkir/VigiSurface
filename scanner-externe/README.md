# VigiSurface – plateforme

Version V03 – 08/12/2026 – Anas OUFKIR

Scan externe non intrusif, note de A à F et rapport PDF pour dirigeant. Interface web HTTPS sur le port 4443 et CLI.

## Architecture (Docker Compose)

| Service | Rôle |
| --- | --- |
| web | interface HTTPS 4443 (administration `/admin`), migrations Alembic au démarrage |
| worker | exécute les scans externes de la file Redis, un à la fois (VPS partagé, débit nmap limité) |
| worker-interne | exécute les analyses internes (file `interne`), pour qu'une collecte d'agent n'attende pas la fin d'un scan |
| planificateur | crée les scans mensuels dans la fenêtre `VS_FENETRE_SCAN` (01:00-06:00 par défaut, hors montage vidéo), purge RGPD quotidienne |
| db | PostgreSQL 16 (clients, cibles, autorisations, historique des scans) |
| redis | file d'attente des scans (RQ) |
| prometheus | métriques et règles d'alerte, `127.0.0.1:9090` (tunnel SSH) |
| node-exporter | disque, mémoire et CPU du VPS |

Le journal légal reste un fichier ajout seul : `data/journal.jsonl`. Une autorisation révoquée est conservée en base (date de révocation), jamais effacée.

## Ce que fait l'outil

| Mode | Autorisation | Contrôles |
| --- | --- | --- |
| passif (pré-audit) | non requise | DNS, SPF/DKIM/DMARC/CAA, sous-domaines (crt.sh), ports et failles indexés (Shodan InternetDB), en-têtes HTTP et TLS du site comme un visiteur |
| actif | AUT signée, en cours de validité | idem + nmap `-sT -sV` (sans script NSE, débit limité) sur les seules IP autorisées, correspondance NVD + KEV CISA + EPSS |

- « Vulnérable » = certain : version exacte dans NVD, ou version exacte du paquet Ubuntu/Debian listée par OSV (OpenSSH). Ce qui ne peut pas être prouvé depuis l'extérieur est « Non confirmé », listé en annexe et hors note.
- Toute action est journalisée dans `data/journal.jsonl` (début, fin, refus, IP source, référence AUT, IP scannées et exclues).
- Une IP résolue mais absente de l'autorisation n'est pas scannée.
- Un seul scan à la fois (VPS partagé).

## Installation sur le VPS

```bash
sudo git clone https://github.com/Anasoufkir/VigiSurface.git /opt/vigisurface
sudo chown -R $USER:$USER /opt/vigisurface
cd /opt/vigisurface/scanner-externe
cp .env.example .env
sed -i "s/^VS_WEB_TOKEN=.*/VS_WEB_TOKEN=$(openssl rand -hex 24)/" .env
sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(openssl rand -hex 24)/" .env
sed -i "s/^VS_SOURCE_IP=.*/VS_SOURCE_IP=$(curl -4 -s ifconfig.me)/" .env
mkdir -p data && sudo chown 10001:10001 data
docker compose up -d --build
docker compose logs -f
grep VS_WEB_TOKEN .env
```

Administration : `https://<IP-du-VPS>:4443/admin`, site public et espace client : `https://<IP-du-VPS>:4443/` (certificat auto-signé au premier démarrage, dans `data/tls/`).

Mise à jour depuis l'étape 1 (le conteneur `vigisurface` devient `vigisurface-web`, les autorisations YAML sont importées en base au premier démarrage) :

```bash
cd /opt/vigisurface && git pull
cd scanner-externe
grep -q '^POSTGRES_PASSWORD=' .env || echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose up -d --build --remove-orphans
docker compose logs -f web
```

## Sécurité du port 4443

L'espace client impose que 4443 soit joignable par tous. L'administration se limite avec `VS_ADMIN_IPS` (404 pour les autres IP).

Avant l'ouverture aux clients (ou pour un usage administration seul), Docker publie ses ports en contournant ufw. Pour limiter l'accès à votre IP :

```bash
sudo tee -a /etc/ufw/after.rules > /dev/null <<'R'
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -p tcp --dport 4443 ! -s <VOTRE_IP> -j DROP
-A DOCKER-USER -j RETURN
COMMIT
R
sudo ufw reload
```

Ne pas installer iptables-persistent : il désinstalle ufw.

Ou écouter seulement en local et passer par un tunnel SSH :

```bash
sed -i "s/^VS_BIND=.*/VS_BIND=127.0.0.1/" .env && docker compose up -d
ssh -L 4443:127.0.0.1:4443 <utilisateur>@<IP-du-VPS>
```

Derrière nginx (nginx écoute sur 4443, le conteneur sur 127.0.0.1:8443) : `VS_BIND=127.0.0.1` et `VS_PORT=8443` dans `.env`, puis `proxy_pass https://127.0.0.1:8443;` avec `proxy_ssl_verify off;`.

Certificat Let's Encrypt existant (Caddy, certbot) : copier `cert.pem` et `key.pem` dans `data/tls/` puis `docker compose restart`.

## Utilisation en ligne de commande

```bash
docker compose exec web vigisurface client ajouter --nom "Exemple SARL" --email dirigeant@exemple.fr --offre essentiel
docker compose exec web vigisurface client lister
docker compose exec web vigisurface autorisation ajouter --reference AUT-2026-001 --client "Exemple SARL" --client-id 1 -d exemple.fr -d www.exemple.fr -i 203.0.113.10 --debut 2026-12-10 --fin 2027-12-09 --signee --document autorisations/AUT-2026-001.pdf
docker compose exec web vigisurface cible ajouter --client-id 1 --valeur exemple.fr --mode actif --jour 5
docker compose exec web vigisurface autorisation lister
docker compose exec web vigisurface scan exemple.fr --mode passif
docker compose exec web vigisurface scan exemple.fr --mode actif
docker compose exec web vigisurface scan exemple.fr --mode actif --marque "ESN Partenaire"
docker compose exec web vigisurface scan exemple.fr --mode actif --client-id 1
docker compose exec web vigisurface rapport <scan_id>
docker compose exec planificateur vigisurface planificateur --une-fois
docker compose exec web vigisurface journal -n 50
docker compose exec web vigisurface autorisation supprimer AUT-2026-001
```

Résultats : `data/scans/<scan_id>/rapport.pdf` (2 pages dirigeant + annexe technique) et `resultat.json`, copie du résultat en base (historique, évolution de la note).

Le scan mensuel d'une cible n'est créé que si le client a une offre payante active (Essentiel, Complet, Continu, ou client final d'un partenaire actif). Le scan actif reste refusé sans autorisation signée et valide du client.

## Arrêter ou relancer un scan

Dans `/admin`, chaque scan en attente ou en cours a un bouton « Arrêter » : la tâche est retirée de la file, ou le processus du worker est tué avec nmap. Le scan passe à « annulé » (journal `scan_annule`). Les autres ont un bouton « Relancer » qui crée un nouveau scan identique.

## Ce qui est installé chez le client, selon l'offre

| Offre | Chez le client | Ce que fait la plateforme |
| --- | --- | --- |
| Audit gratuit, Essentiel | rien | scan externe non intrusif (autorisation signée) |
| Complet, accès SSH | `install-ssh.sh` une fois : compte `audit` sans mot de passe, collecteur en lecture seule, sudo limité à ce script, clé de la plateforme restreinte à son IP et à cette commande | se connecte en SSH (à la demande ou chaque mois dans la fenêtre de scan), analyse la collecte |
| Complet, sans SSH | rien d'installé : il lance `audit-collect.sh` et dépose le fichier (espace client ou envoi à l'admin) | analyse le fichier déposé |
| Continu | `install-agent.sh` : service systemd horaire en lecture seule (`ProtectSystem=strict`), aucun port ouvert, sortie HTTPS seule | reçoit l'inventaire chaque heure (`POST /api/agent/collecte`, jeton `vsa_…`), alerte dans l'heure, signale les agents muets depuis 3 h |

Commandes à transmettre : fiche client, section « Serveurs ». Scripts servis par la plateforme sous `/installation/` (avec `--pinnedpubkey` tant que le certificat est auto-signé). Désinstallation : `sudo bash install-ssh.sh --desinstaller` ou `sudo bash install-agent.sh --desinstaller`.

## Analyse interne (offres Complet et Continu)

- Moteur : `check_sec` du dépôt (copié dans l'image), paquets comparés aux avis Debian/Ubuntu via OSV, priorité KEV CISA et EPSS, indicateurs de compromission, écarts par rapport à une référence validée.
- La dernière analyse de chaque serveur (moins de 35 jours) entre dans la note du scan externe (catégorie « Serveurs ») et dans le PDF.
- Chaque analyse a son PDF (verdict, paquets à mettre à jour, priorités) et le rapport technique HTML complet de check_sec.
- « Valider comme référence » est refusé tant qu'un indicateur de compromission n'est pas investigué (case « forcer »).
- Analyse SSH : l'hôte doit figurer dans une autorisation signée du client (sauf mode test, journalisé).
- Alertes : nouvelle faille P1 ou KEV, indicateur de compromission, écart critique ou élevé, par rapport à l'analyse précédente du serveur.

## E-mails

Tous les e-mails (rapport, alerte, alerte serveur, lien de connexion, notifications admin) ont une version HTML et une version texte : logo et couleurs VigiSurface, signature (`VS_SIGNATURE_NOM`, `VS_SIGNATURE_TITRE`, `VS_SIGNATURE_TEL`, `VS_EDITEUR_EMAIL`, `VS_SITE_URL`), mentions légales, lien de désabonnement (`/desabonnement/…` et en-tête `List-Unsubscribe` en un clic) pour les rapports et alertes. Clients finaux d'une ESN : marque blanche de l'ESN (ni logo ni signature VigiSurface). Réponse : `Reply-To` vers l'adresse de contact.

## Alertes et envois (étape 3)

- Après chaque scan terminé d'un client Essentiel, Complet ou Continu (ou client final d'un partenaire) : alerte par e-mail pour chaque nouveau point critique certain (gravité critique, faille KEV, ou faille élevée confirmée) absent du scan précédent, et pour une note qui baisse de 2 lettres ou passe à D-F.
- Scan planifié : rapport PDF envoyé automatiquement. Scan manuel : bouton « Envoyer le rapport » sur la page du scan.
- Client final d'une ESN : alertes et rapports envoyés à l'ESN, à sa marque.
- Administrateur (`VS_ADMIN_EMAIL`) : scan planifié refusé (autorisation absente ou expirée), autorisations qui expirent dans 30 jours.
- Sans `VS_SMTP_HOST`, les messages sont déposés dans `data/boite-envoi/*.eml` (rien ne part).
- Chaque envoi est tracé (table `envois` et journal). Une erreur SMTP ne fait pas échouer le scan.

## Site public, espace client et paiement (étape 4)

| Adresse | Contenu |
| --- | --- |
| `/` | page d'accueil, offres, formulaire « Audit gratuit » (demandes visibles dans `/admin`) |
| `/mentions-legales`, `/confidentialite` | pages légales (SIRET, adresse via `.env`) |
| `/espace` | espace client par lien magique : note, évolution, rapports PDF, alertes, autorisation à imprimer, abonnement |
| `/espace` (ESN) | clients finaux, niveau par client, marque blanche, facturation par palier |
| `/stripe/webhook` | événements Stripe (signature vérifiée, chaque événement traité une seule fois) |

- Lien magique : valable 20 minutes, usage unique, ouverture par un bouton (les antivirus de messagerie qui suivent les liens ne le consomment pas). Réponse identique que l'adresse existe ou non. Session de 7 jours.
- Stripe Checkout en abonnement, prix HT du catalogue (`facturation.py`), annuel = 10 mois. Complet et Continu : 3 serveurs inclus, serveurs en plus facturés. ESN : palier 1-9, 10-29, 30+ selon le nombre de clients finaux actifs ; ajout ou retrait = mise à jour proratisée de l'abonnement. « 1er mois offert » (case dans la fiche client) = 30 jours d'essai.
- Webhook Stripe à créer dans le tableau de bord Stripe : `https://<domaine>:4443/stripe/webhook`, événements `checkout.session.completed`, `customer.subscription.updated`, `customer.subscription.deleted`, `invoice.payment_failed`. Stripe exige un certificat valide (Let's Encrypt), pas l'auto-signé.
- Paiement accepté : offre et statut mis à jour, scans mensuels activés. Impayé : statut suspendu (plus de scan). Résiliation : retour à l'offre Audit.
- Activer le portail client Stripe (factures, carte, résiliation) dans le tableau de bord Stripe.
- Port 4443 ouvert à tous pour l'espace client : protéger `/admin` avec `VS_ADMIN_IPS`.

## Exploitation (étape 5)

Prometheus (accès par tunnel) :

```bash
ssh -L 9090:127.0.0.1:9090 <utilisateur>@<IP-du-VPS>
```

Puis `http://localhost:9090/alerts`. Règles dans `monitoring/alertes.yml` : interface ou base injoignable, planificateur arrêté, file bloquée, scans en retard ou en erreur, e-mails en erreur, autorisations à renouveler, disque sous 15 %, mémoire sous 10 %. Pas d'Alertmanager : les alertes se lisent dans Prometheus (les avis métier partent déjà par e-mail).

Le jeton de `/metrics` est généré au premier démarrage dans `data/jeton-metriques` (ou fixé par `VS_METRICS_TOKEN`).

Sauvegardes : assurées par la sauvegarde quotidienne automatique du VPS OVH (aucun service de sauvegarde dans la pile).

GitLab CI (`.gitlab-ci.yml` à la racine) : ruff, pytest sur PostgreSQL 16, image poussée dans le registre GitLab, Trivy (échec sur faille critique corrigeable), déploiement manuel par SSH. Variables à créer dans GitLab : `SSH_CLE_PRIVEE` (type fichier), `SSH_KNOWN_HOSTS`, `DEPLOY_USER`, `DEPLOY_HOST`, `VS_BASE_URL`. Le dépôt étant sur GitHub, connecter GitLab en « CI/CD for external repository » ou en miroir.

## Réglages (.env)

| Variable | Rôle |
| --- | --- |
| VS_WEB_TOKEN | jeton d'accès web (16 caractères min.) |
| VS_SOURCE_IP | IP source inscrite au journal et dans l'autorisation |
| VS_NVD_API_KEY | clé NVD gratuite, conseillée (sinon 1 requête / 6 s) |
| VS_NMAP_MAX_RATE | paquets/s max (50 par défaut) |
| VS_NMAP_TOP_PORTS | nombre de ports testés (1000 par défaut) |
| VS_OFFLINE | 1 = aucune base externe (tests) |
| VS_BIND | 0.0.0.0 ou 127.0.0.1 |
| VS_PORT | port publié sur l'hôte (4443, ou 8443 derrière nginx) |
| POSTGRES_PASSWORD | mot de passe PostgreSQL |
| VS_BASE_URL | adresse publique (liens dans les e-mails) |
| VS_FENETRE_SCAN | plage horaire des scans planifiés, heure locale (01:00-06:00) |
| VS_FUSEAU | fuseau horaire (Europe/Paris) |
| VS_RETENTION_MOIS | conservation des scans (24 mois, RGPD) |
| VS_ADMIN_IPS | IP ou plages autorisées sur `/admin` (vide = toutes, jeton requis) |
| VS_MODE_TEST | 1 = phase de test : scans actifs lancés depuis l'administration sans autorisation client (bandeau « MODE TEST », chaque scan journalisé `scan_sans_autorisation`). Jamais pour les scans planifiés. Remettre à 0 avant le premier client. |
| VS_SMTP_HOST, VS_SMTP_PORT, VS_SMTP_SECURITE | serveur SMTP (starttls, ssl ou none) |
| VS_SMTP_USER, VS_SMTP_PASSWORD, VS_SMTP_FROM | compte d'envoi et expéditeur |
| VS_ADMIN_EMAIL | destinataire des avis d'administration |
| VS_STRIPE_SECRET_KEY | clé secrète Stripe (sk_test_… puis sk_live_…) ; vide = paiement fermé |
| VS_STRIPE_WEBHOOK_SECRET | secret de signature du webhook (whsec_…) |
| VS_EDITEUR_NOM, VS_EDITEUR_SIRET, VS_EDITEUR_ADRESSE, VS_EDITEUR_EMAIL | mentions légales |
| VS_MENTION_TVA | mention TVA (franchise en base de la micro-entreprise) |
| VS_METRICS_TOKEN | jeton de `/metrics` (vide = généré dans `data/jeton-metriques`) |

Clé NVD : https://nvd.nist.gov/developers/request-an-api-key

## Note A-F

Seuls les constats certains comptent. Pénalités : critique 40, élevée 20, moyenne 8, faible 3 ; plafond 60 par catégorie. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 45, E ≥ 30, F sinon. Faille KEV : E au mieux. Critique : D au mieux.

## Développement

```bash
uv venv -p 3.12 .venv && . .venv/bin/activate
uv pip install -e ".[dev]"
pytest -q
VS_TEST_DATABASE_URL="postgresql+psycopg://postgres:postgres@localhost:5432/vs_test" pytest -q
alembic revision --autogenerate -m "description"
```

Sans `VS_DATABASE_URL`, la base est un fichier SQLite dans `data/` (développement uniquement).

## Limites connues

- TLS vérifié en Python (certificat, TLS 1.0/1.1/1.3), pas de testssl.sh : pas d'analyse fine des suites de chiffrement.
- Correspondance des failles par CPE nmap : faux positifs possibles, d'où le statut « À vérifier » pour les versions de distribution.
- OSV n'est pas utilisé pour le scan externe ; il sert à l'analyse interne (offres Complet et Continu), où les versions de paquets sont exactes.
- DKIM : seuls les sélecteurs courants sont testés.
