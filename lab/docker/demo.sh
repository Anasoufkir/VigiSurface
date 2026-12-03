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

step "0. Construction des images"
"${DC[@]}" --profile tools build -q || exit 3
mkdir -p reports baselines

step "1. Démarrage de la cible (Debian 12 + SSH + nginx) et clé du bastion"
"${DC[@]}" run --rm --no-deps bastion keygen
"${DC[@]}" up -d target
ready=0
for _ in $(seq 1 90); do "${DC[@]}" logs target 2>/dev/null | grep -q "prête" && { ready=1; break; }; sleep 1; done
[ $ready = 1 ] || { echo "La cible n'a pas démarré :"; "${DC[@]}" logs --tail 20 target; exit 3; }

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
echo
[ $code -eq 2 ] && echo "✔ Résultat attendu : ÉCART SUSPECT (code 2)" || echo "✘ Code inattendu : $code"
echo "Rapports : $(pwd)/reports/"
ls -1t reports/*.html | head -2
echo
echo "Nettoyage : ./demo.sh --clean"
