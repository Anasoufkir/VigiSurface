#!/usr/bin/env bash
# =============================================================================
# VigiSurface : accès SSH en LECTURE SEULE pour l'analyse interne (offre Complet)
# -----------------------------------------------------------------------------
# Crée un compte « audit » sans mot de passe, installe le collecteur (lecture seule,
# propriété root), une règle sudo limitée à ce seul script, et la clé SSH de la
# plateforme restreinte à son IP ({{ source_ip }}) et à cette seule commande.
# Aucun démon, aucune tâche planifiée, aucune dépendance installée.
#
#   sudo bash install-ssh.sh                 installer
#   sudo bash install-ssh.sh --desinstaller  tout retirer
# =============================================================================
set -euo pipefail
URL="{{ base_url }}"
PIN="{{ pin }}"
PUBKEY="{{ public_key }}"
SOURCE_IP="{{ source_ip }}"
[ "$(id -u)" = 0 ] || { echo "À exécuter en root (sudo)." >&2; exit 1; }

if [ "${1:-}" = "--desinstaller" ]; then
  rm -f /etc/sudoers.d/50-vigisurface-audit /usr/local/sbin/audit-collect
  id audit >/dev/null 2>&1 && userdel -r audit 2>/dev/null || true
  echo "Accès VigiSurface retiré."
  exit 0
fi
case "$PUBKEY" in ssh-ed25519\ *) ;; *) echo "Clé de la plateforme absente : contactez-nous." >&2; exit 1;; esac

CURL=(curl -fsS --max-time 60)
[ -n "$PIN" ] && CURL+=(-k --pinnedpubkey "$PIN")
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
"${CURL[@]}" -o "$TMP" "$URL/installation/audit-collect.sh"
head -1 "$TMP" | grep -q bash || { echo "Téléchargement invalide." >&2; exit 1; }

id audit >/dev/null 2>&1 || useradd --system --create-home --shell /bin/sh --comment "VigiSurface audit (lecture seule)" audit
usermod -p '*' audit
install -o root -g root -m 0755 "$TMP" /usr/local/sbin/audit-collect
sha256sum /usr/local/sbin/audit-collect

cat > /etc/sudoers.d/50-vigisurface-audit <<'SUDO'
# VigiSurface : le compte audit ne peut lancer QUE le collecteur en lecture seule, sans argument
Defaults:audit !requiretty, env_reset
audit ALL=(root) NOPASSWD: /usr/local/sbin/audit-collect ""
SUDO
chmod 0440 /etc/sudoers.d/50-vigisurface-audit
visudo -cf /etc/sudoers.d/50-vigisurface-audit

install -d -o audit -g audit -m 0700 /home/audit/.ssh
FROM=""
[ -n "$SOURCE_IP" ] && FROM="from=\"$SOURCE_IP\","
printf '%scommand="sudo -n /usr/local/sbin/audit-collect",restrict %s\n' "$FROM" "$PUBKEY" > /home/audit/.ssh/authorized_keys
chown audit:audit /home/audit/.ssh/authorized_keys
chmod 0600 /home/audit/.ssh/authorized_keys
echo "OK. Communiquez à VigiSurface : nom du serveur, adresse joignable en SSH et port."
