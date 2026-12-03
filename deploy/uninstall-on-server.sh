#!/usr/bin/env bash
# Retire complètement check_sec du serveur audité (à exécuter en root).
set -euo pipefail
rm -f /etc/sudoers.d/50-checksec-audit /usr/local/sbin/audit-collect
userdel --remove audit 2>/dev/null || true
echo "check_sec retiré."
