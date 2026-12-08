#!/usr/bin/env bash
# =============================================================================
# VigiSurface : installation de l'agent en LECTURE SEULE (offre Continu)
# -----------------------------------------------------------------------------
# Installe : le collecteur et l'agent dans /usr/local/lib/vigisurface, la configuration
# dans /etc/vigisurface (root, 0600) et un service systemd horaire, en lecture seule
# (ProtectSystem=strict). Aucun port ouvert, aucune dépendance installée, aucune
# modification de votre configuration. Seule sortie réseau : HTTPS vers {{ base_url }}.
#
#   sudo bash install-agent.sh                 installer (le jeton est demandé)
#   sudo bash install-agent.sh --desinstaller  tout retirer
# =============================================================================
set -euo pipefail
URL="{{ base_url }}"
PIN="{{ pin }}"
[ "$(id -u)" = 0 ] || { echo "À exécuter en root (sudo)." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd requis." >&2; exit 1; }
command -v curl >/dev/null || { echo "curl requis." >&2; exit 1; }

if [ "${1:-}" = "--desinstaller" ]; then
  systemctl disable --now vigisurface-agent.timer 2>/dev/null || true
  rm -f /etc/systemd/system/vigisurface-agent.service /etc/systemd/system/vigisurface-agent.timer
  rm -rf /usr/local/lib/vigisurface /etc/vigisurface
  systemctl daemon-reload
  echo "Agent VigiSurface désinstallé."
  exit 0
fi

CURL=(curl -fsS --max-time 60)
[ -n "$PIN" ] && CURL+=(-k --pinnedpubkey "$PIN")
TOKEN="${VS_JETON:-}"
if [ -z "$TOKEN" ]; then
  read -rsp "Jeton de l'agent (commence par vsa_) : " TOKEN </dev/tty; echo
fi
case "$TOKEN" in vsa_*) ;; *) echo "Jeton invalide." >&2; exit 1;; esac

install -d -o root -g root -m 0755 /usr/local/lib/vigisurface
install -d -o root -g root -m 0700 /etc/vigisurface
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
for f in audit-collect.sh agent.sh vigisurface-agent.service vigisurface-agent.timer; do
  "${CURL[@]}" -o "$TMP/$f" "$URL/installation/$f"
done
head -1 "$TMP/audit-collect.sh" | grep -q bash || { echo "Téléchargement invalide." >&2; exit 1; }
install -o root -g root -m 0755 "$TMP/audit-collect.sh" /usr/local/lib/vigisurface/audit-collect.sh
install -o root -g root -m 0755 "$TMP/agent.sh" /usr/local/lib/vigisurface/agent.sh
install -o root -g root -m 0644 "$TMP/vigisurface-agent.service" /etc/systemd/system/vigisurface-agent.service
install -o root -g root -m 0644 "$TMP/vigisurface-agent.timer" /etc/systemd/system/vigisurface-agent.timer
umask 077
printf 'VS_URL=%s\nVS_JETON=%s\nVS_PIN=%s\nVS_INTEGRITE=1\n' "$URL" "$TOKEN" "$PIN" > /etc/vigisurface/agent.conf
sha256sum /usr/local/lib/vigisurface/*.sh
systemctl daemon-reload
systemctl enable --now vigisurface-agent.timer
echo "Premier envoi en cours (1 à 5 minutes)..."
systemctl start vigisurface-agent.service && echo "OK : l'agent a envoyé son premier inventaire." \
  || { echo "Échec du premier envoi : journalctl -u vigisurface-agent.service" >&2; exit 1; }
