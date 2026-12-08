#!/bin/sh
set -eu
mkdir -p "$VS_DATA_DIR/tls" "$VS_DATA_DIR/scans"
if [ ! -s "$VS_TLS_CERT" ] || [ ! -s "$VS_TLS_KEY" ]; then
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 \
    -keyout "$VS_TLS_KEY" -out "$VS_TLS_CERT" \
    -subj "/CN=${VS_TLS_CN:-vigisurface}" >/dev/null 2>&1
  chmod 600 "$VS_TLS_KEY"
  echo "Certificat auto-signé généré dans $VS_DATA_DIR/tls"
fi
if [ "${VS_MIGRER:-0}" = "1" ]; then
  JETON="$VS_DATA_DIR/jeton-metriques"
  if [ -z "${VS_METRICS_TOKEN:-}" ]; then
    [ -s "$JETON" ] || (umask 022 && openssl rand -hex 24 | tr -d '\n' > "$JETON")
    VS_METRICS_TOKEN=$(cat "$JETON")
    export VS_METRICS_TOKEN
  else
    (umask 022 && printf '%s' "$VS_METRICS_TOKEN" > "$JETON")
  fi
  vigisurface db migrer
  if [ -s "$VS_DATA_DIR/autorisations.yaml" ]; then
    vigisurface db importer-yaml
  fi
fi
exec "$@"
