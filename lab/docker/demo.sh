#!/usr/bin/env bash
# =============================================================================
# Démonstration complète check_sec avec Docker :
#   1. démarre la cible Debian 12 et prépare le bastion
#   2. premier scan SSH  → serveur sain
#   3. validation de la référence
#   4. compromission simulée de la cible
#   5. nouveau scan     → ÉCART SUSPECT, avec le détail de chaque trace laissée
#
#   ./demo.sh             démonstration
#   ./demo.sh --clean     arrête et supprime le laboratoire
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")"
DC=(docker compose)

if [ "${1:-}" = "--clean" ]; then
  "${DC[@]}" --profile tools down -v --remove-orphans
  rm -rf reports baselines
  exit 0
fi

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die()  { printf '\n\033[31m✘ %s\033[0m\n' "$*"; exit 3; }

step "Vérifications"
command -v docker >/dev/null || die "Docker n'est pas installé (https://docs.docker.com/get-docker/)."
docker info >/dev/null 2>&1 || die "Docker est installé mais ne tourne pas : lancez Docker Desktop (ou 'sudo systemctl start docker'), ou ajoutez votre utilisateur au groupe docker."
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 manquant ('docker compose'). Mettez Docker à jour."
echo "✔ $(docker --version) — $(docker compose version --short 2>/dev/null)"

step "0. Construction des images (première fois : 3 à 10 minutes, téléchargement de Debian et des paquets)"
"${DC[@]}" --profile tools build || die "La construction a échoué (voir les messages ci-dessus)."
mkdir -p reports baselines

step "1. Démarrage de la cible (Debian 12 + SSH + nginx)"
"${DC[@]}" up -d target || die "Impossible de démarrer la cible."
ready=0
for _ in $(seq 1 90); do "${DC[@]}" logs target 2>/dev/null | grep -q "prête" && { ready=1; break; }; sleep 1; done
[ $ready = 1 ] || { "${DC[@]}" logs --tail 30 target; die "La cible n'a pas démarré (journal ci-dessus)."; }
"${DC[@]}" ps

step "2. Premier scan SSH (lecture seule)"
"${DC[@]}" run --rm bastion scan; [ $? -le 2 ] || { echo "Échec du scan"; exit 3; }
echo "   (orange attendu : la cible n'a pas de référence et peut avoir des paquets à mettre à jour)"

step "3. Validation de la référence"
"${DC[@]}" run --rm bastion baseline "Serveur sain, validé lors de la démo" || exit 3

step "4. Compromission simulée de la cible"
"${DC[@]}" exec -T target /lab/compromise.sh

step "5. Nouveau scan"
"${DC[@]}" run --rm bastion scan
code=$?

step "6. Vue du périmètre (inventaire du labo : la cible + un serveur jamais audité)"
"${DC[@]}" run --rm --no-deps bastion perimetre

echo
[ $code -eq 2 ] && echo "✔ Résultat attendu : ÉCART SUSPECT (code 2)" || echo "✘ Code inattendu : $code"
echo "Rapports : $(pwd)/reports/"
ls -1t reports/*.html | head -3
echo
echo "La cible tourne toujours :  docker compose ps   |   journal : docker compose logs target"
echo "Ouvrir le rapport : xdg-open (Linux) / open (macOS) / explorer.exe (WSL) sur le fichier .html ci-dessus"
echo "Nettoyage : ./demo.sh --clean"
