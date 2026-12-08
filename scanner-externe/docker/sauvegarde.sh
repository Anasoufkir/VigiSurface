#!/bin/sh
# Sauvegarde quotidienne : dump PostgreSQL (format custom) + archive de data/ (rapports, journal, autorisations).
set -eu
DEST=/sauvegardes
HEURE=${VS_SAUVEGARDE_HEURE_UTC:-2}
RETENTION=${VS_SAUVEGARDE_RETENTION_JOURS:-14}
export PGPASSWORD="$POSTGRES_PASSWORD"
mkdir -p "$DEST"
chmod 755 "$DEST"

sauvegarder() {
  d=$(date -u +%Y%m%d-%H%M)
  pg_dump -h db -U vigisurface -d vigisurface -Fc -f "$DEST/.vigisurface-$d.dump"
  mv "$DEST/.vigisurface-$d.dump" "$DEST/vigisurface-$d.dump"
  tar -czf "$DEST/.donnees-$d.tar.gz" -C /app --exclude=data/cache --exclude=data/boite-envoi data
  mv "$DEST/.donnees-$d.tar.gz" "$DEST/donnees-$d.tar.gz"
  chmod 600 "$DEST"/vigisurface-*.dump "$DEST"/donnees-*.tar.gz
  find "$DEST" -maxdepth 1 \( -name 'vigisurface-*.dump' -o -name 'donnees-*.tar.gz' \) -mtime +"$RETENTION" -delete
  echo "$(date -u +%FT%TZ) sauvegarde $d terminée"
}

if [ "${1:-}" = "maintenant" ]; then
  sauvegarder
  exit 0
fi

while true; do
  jour=$(date -u +%Y%m%d)
  if [ "$(date -u +%H)" -ge "$HEURE" ] && ! ls "$DEST"/vigisurface-"$jour"-*.dump >/dev/null 2>&1; then
    sauvegarder || echo "$(date -u +%FT%TZ) ÉCHEC de la sauvegarde" >&2
  fi
  sleep 300
done
