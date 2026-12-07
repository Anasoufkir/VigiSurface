#!/usr/bin/env bash
# =============================================================================
# Lanceur des tâches planifiées check_sec (bastion)
#
#   checksec-cron.sh scan     audit SSH de tout l'inventaire + vue du périmètre (hebdomadaire)
#   checksec-cron.sh veille   veille : nouvelles failles uniquement, sans toucher aux serveurs (quotidienne)
#
# Configuration et secrets : /etc/checksec/checksec.env (modèle : checksec.env.example), droits 600.
# Chaque lundi, la veille notifie même sans changement : preuve hebdomadaire qu'elle fonctionne.
#
# CHECKSEC_DOCKER="1" : la veille tourne dans le conteneur « bastion » (compose.yaml à la racine du dépôt),
# sans Python sur l'hôte. Collectes et état : lab/docker/reports ; produits surveillés : lab/docker/config.
# =============================================================================
set -uo pipefail
ENV_FILE="${CHECKSEC_ENV:-/etc/checksec/checksec.env}"
if [ -r "$ENV_FILE" ]; then
  if [ "$(stat -c %a "$ENV_FILE" 2>/dev/null)" != "600" ] && [ "$(stat -c %a "$ENV_FILE" 2>/dev/null)" != "400" ]; then
    echo "Refusé : $ENV_FILE contient des secrets et doit avoir les droits 600 (chmod 600 $ENV_FILE)" >&2
    exit 3
  fi
  set -a; . "$ENV_FILE"; set +a
fi
umask 077
cd "${CHECKSEC_HOME:?CHECKSEC_HOME non défini (dossier du dépôt check_sec)}" || exit 3
read -r -a GLOBAL <<< "${CHECKSEC_OPTIONS:-}"
if [ "${CHECKSEC_DOCKER:-0}" = "1" ]; then
  # Options globales et secrets passent par l'environnement (jamais par la ligne de commande) ;
  # --no-deps : la veille n'a pas besoin de la cible du laboratoire ; -T : pas de terminal (cron, systemd).
  export CHECKSEC_OPTS="${CHECKSEC_OPTIONS:-}" CHECKSEC_WEBHOOK="${CHECKSEC_WEBHOOK:-}" \
         CHECKSEC_SMTP_PASSWORD="${CHECKSEC_SMTP_PASSWORD:-}"
  CS=(docker compose -f "$PWD/compose.yaml" run --rm -T --no-deps bastion)
else
  CS=(python3 -m checksec "${GLOBAL[@]}")
fi
echo "== $(date -u +%Y-%m-%dT%H:%M:%SZ) checksec ${1:-?}"

case "${1:-}" in
  scan)
    if [ "${CHECKSEC_DOCKER:-0}" = "1" ]; then
      echo "En mode Docker, seule la veille est planifiable : l'audit SSH se lance depuis un bastion Python." >&2
      exit 3
    fi
    "${CS[@]}" scan-all "${CHECKSEC_INVENTAIRE:?CHECKSEC_INVENTAIRE non défini}" \
      -i "${CHECKSEC_CLE:?CHECKSEC_CLE non défini}" --max-age "${CHECKSEC_MAX_AGE:-8}"
    ;;
  veille)
    args=(veille)
    [ -n "${CHECKSEC_SURVEILLER:-}" ] && args+=(--surveiller "$CHECKSEC_SURVEILLER")
    [ "${CHECKSEC_MASQUER:-0}" = "1" ] && args+=(--masquer-hotes)
    [ "${CHECKSEC_NOTIFIER:-changements}" = "urgent" ] && args+=(--seulement-urgent)
    [ "$(date +%u)" = "1" ] && args+=(--toujours)
    if [ -n "${CHECKSEC_MAIL_TO:-}" ]; then
      args+=(--mail-to "$CHECKSEC_MAIL_TO" --smtp-host "${CHECKSEC_SMTP_HOST:-localhost}"
             --smtp-port "${CHECKSEC_SMTP_PORT:-587}" --smtp-tls "${CHECKSEC_SMTP_TLS:-starttls}")
      [ -n "${CHECKSEC_MAIL_FROM:-}" ] && args+=(--mail-from "$CHECKSEC_MAIL_FROM")
      [ -n "${CHECKSEC_SMTP_USER:-}" ] && args+=(--smtp-user "$CHECKSEC_SMTP_USER")
    fi
    [ -n "${CHECKSEC_WEBHOOK:-}" ] && args+=(--webhook-format "${CHECKSEC_WEBHOOK_FORMAT:-slack}")
    "${CS[@]}" "${args[@]}"
    ;;
  *)
    echo "usage : $0 scan|veille" >&2; exit 3 ;;
esac
code=$?
echo "== fin (code $code : 0 rien de neuf · 1 changements · 2 urgent · 3 problème)"
exit $code
