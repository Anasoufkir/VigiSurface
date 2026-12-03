#!/usr/bin/env bash
# =============================================================================
# check_sec — test en une commande
#   ./tester.sh            tests automatisés + rapport de démonstration
#   ./tester.sh --local    en plus : audite CETTE machine (Linux) en lecture seule
#   sudo ./tester.sh --local   idem avec couverture complète (root)
# =============================================================================
set -u
cd "$(dirname "$0")"
OUT="reports"
mkdir -p "$OUT"
ok=0

command -v python3 >/dev/null || { echo "python3 est requis (>= 3.8)"; exit 3; }
echo "== 1/3 Tests automatisés"
if python3 -m unittest discover -s tests; then echo "   -> OK"; else echo "   -> ÉCHEC"; ok=1; fi

echo
echo "== 2/3 Rapport de démonstration (serveur et CVE fictifs)"
python3 -m checksec.demo "$OUT" || ok=1

if [ "${1:-}" = "--local" ]; then
  echo
  echo "== 3/3 Audit de cette machine (lecture seule)"
  if [ "$(uname -s)" != "Linux" ]; then
    echo "   Linux requis (sous Windows : WSL ; sous macOS : lancer sur un serveur Linux)."
  else
    [ "$(id -u)" = 0 ] || echo "   (sans root : couverture partielle — relancer avec sudo pour tout voir)"
    collect="$OUT/$(hostname)-local.collect.txt"
    bash collector/audit-collect.sh > "$collect"
    python3 -m checksec --out "$OUT" --baseline-dir baselines analyze "$collect"
    echo "   (code de sortie : 0 conforme, 1 à corriger, 2 écart suspect)"
  fi
else
  echo
  echo "== 3/3 (ignoré) — relancer avec --local pour auditer cette machine"
fi

echo
echo "Rapports HTML générés :"
ls -1t "$OUT"/*.html 2>/dev/null | head -5
exit $ok
