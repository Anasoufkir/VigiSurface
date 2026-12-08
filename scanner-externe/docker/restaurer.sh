#!/bin/sh
# Restauration : docker compose run --rm sauvegarde restaurer /sauvegardes/vigisurface-AAAAMMJJ-HHMM.dump
set -eu
FICHIER=${1:?usage : restaurer /sauvegardes/vigisurface-AAAAMMJJ-HHMM.dump}
export PGPASSWORD="$POSTGRES_PASSWORD"
pg_restore -h db -U vigisurface -d vigisurface --clean --if-exists --no-owner "$FICHIER"
echo "Base restaurée depuis $FICHIER"
