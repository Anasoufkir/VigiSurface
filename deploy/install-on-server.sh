#!/usr/bin/env bash
# =============================================================================
# Mise en place UNIQUE sur le serveur audité (à exécuter en root, après relecture).
# Crée : un compte « audit » sans mot de passe, le collecteur en lecture seule
# (propriété root, non modifiable par audit), une règle sudo limitée à ce seul
# script, et une clé SSH restreinte (IP source + commande forcée).
#
#   sudo ./install-on-server.sh "<clé publique du bastion>" <IP_DU_BASTION>
#
# Aucun démon, aucune tâche planifiée, aucune dépendance installée.
# Désinstallation : voir deploy/uninstall-on-server.sh
# =============================================================================
set -euo pipefail
PUBKEY="${1:?clé publique ed25519 du bastion requise}"
BASTION_IP="${2:?adresse IP du bastion requise}"
HERE="$(cd "$(dirname "$0")" && pwd)"

[ "$(id -u)" = 0 ] || { echo "à exécuter en root" >&2; exit 1; }
case "$PUBKEY" in ssh-ed25519\ *|ecdsa-sha2-*) ;; *) echo "clé ed25519/ecdsa attendue" >&2; exit 1;; esac

# 1. Compte dédié, sans mot de passe utilisable
id audit >/dev/null 2>&1 || useradd --system --create-home --shell /bin/sh --comment "check_sec audit (lecture seule)" audit
# '*' : aucun mot de passe utilisable, mais compte non « verrouillé » (sshd refuse les comptes
# verrouillés par '!' lorsque UsePAM est désactivé, ce qui bloquerait aussi la clé)
usermod -p '*' audit

# 2. Collecteur : root:root 0755 — audit peut l'exécuter, pas le modifier
install -o root -g root -m 0755 "$HERE/../collector/audit-collect.sh" /usr/local/sbin/audit-collect
sha256sum /usr/local/sbin/audit-collect

# 3. sudo : UNE seule commande, sans argument
cat > /etc/sudoers.d/50-checksec-audit <<'SUDO'
# check_sec : le compte audit ne peut lancer QUE le collecteur, sans argument
Defaults:audit !requiretty, env_reset
audit ALL=(root) NOPASSWD: /usr/local/sbin/audit-collect ""
SUDO
chmod 0440 /etc/sudoers.d/50-checksec-audit
visudo -cf /etc/sudoers.d/50-checksec-audit

# 4. Clé SSH restreinte : IP du bastion uniquement, commande forcée, aucun tunnel/pty
install -d -o audit -g audit -m 0700 /home/audit/.ssh
printf 'from="%s",command="sudo -n /usr/local/sbin/audit-collect",restrict %s\n' "$BASTION_IP" "$PUBKEY" \
  > /home/audit/.ssh/authorized_keys
chown audit:audit /home/audit/.ssh/authorized_keys
chmod 0600 /home/audit/.ssh/authorized_keys

echo "OK. Depuis le bastion :  python3 -m checksec scan $(hostname -f) --user audit -i ~/.ssh/checksec_ed25519"
