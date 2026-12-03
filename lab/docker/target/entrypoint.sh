#!/usr/bin/env bash
# Démarrage de la cible : attend la clé publique du bastion, applique deploy/install-on-server.sh,
# publie l'empreinte de sa clé d'hôte (le bastion la vérifie strictement), puis lance nginx et sshd.
set -euo pipefail

ssh-keygen -A >/dev/null
echo "target $(cat /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f1,2)" > /keys/known_hosts

echo "[cible] attente de la clé du bastion…"
for _ in $(seq 1 120); do [ -s /keys/bastion.pub ] && break; sleep 1; done
[ -s /keys/bastion.pub ] || { echo "clé du bastion absente" >&2; exit 1; }

/opt/checksec/deploy/install-on-server.sh "$(cat /keys/bastion.pub)" "${BASTION_IP:?}"

nginx || echo "[cible] nginx n'a pas démarré (le scan reste possible)"
cron || true
echo "[cible] prête (READY)"
exec /usr/sbin/sshd -D -e
