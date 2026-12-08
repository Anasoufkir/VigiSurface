#!/usr/bin/env bash
# VigiSurface : agent d'inventaire en LECTURE SEULE (offre Continu).
# Lancé chaque heure par vigisurface-agent.timer. Exécute le collecteur (aucune écriture
# sur le disque, aucun changement de configuration) puis envoie le résultat en HTTPS.
set -euo pipefail
umask 077
CONF=/etc/vigisurface/agent.conf
[ -r "$CONF" ] || { echo "configuration absente : $CONF" >&2; exit 1; }
# shellcheck disable=SC1090
. "$CONF"
: "${VS_URL:?}" "${VS_JETON:?}"
export CHECKSEC_INTEGRITY="${VS_INTEGRITE:-1}"

OUT=$(mktemp) HDR=$(mktemp)
trap 'rm -f "$OUT" "$HDR"' EXIT
printf 'Authorization: Bearer %s\n' "$VS_JETON" > "$HDR"
/usr/local/lib/vigisurface/audit-collect.sh | gzip -c > "$OUT"

ARGS=(-fsS --max-time 180 --retry 3 --retry-delay 30 -H @"$HDR"
      -H "Content-Type: text/plain; charset=utf-8" -H "Content-Encoding: gzip"
      -A "vigisurface-agent/1.0" --data-binary @"$OUT")
[ -n "${VS_PIN:-}" ] && ARGS+=(-k --pinnedpubkey "$VS_PIN")
curl "${ARGS[@]}" "$VS_URL/api/agent/collecte"
echo
