#!/usr/bin/env bash
# Commandes du bastion de laboratoire :
#   labctl keygen      crée la clé du bastion (une fois)
#   labctl scan        audite la cible via SSH
#   labctl baseline    valide la dernière collecte comme référence
#   labctl scan-all    audite tout l'inventaire du labo (inventaire.csv) puis produit le périmètre
#   labctl perimetre   vue consolidée du périmètre à partir des rapports existants
set -euo pipefail
KEY=/keys/bastion
CS=(python -m checksec --out /reports --baseline-dir /baselines --cache-dir /cache ${CHECKSEC_OPTS:-})

prepare_ssh() {
  mkdir -p ~/.ssh && chmod 700 ~/.ssh
  for _ in $(seq 1 60); do [ -s /keys/known_hosts ] && break; sleep 1; done
  cp /keys/known_hosts ~/.ssh/known_hosts          # vérification stricte de la clé d'hôte
  for _ in $(seq 1 60); do (exec 3<>/dev/tcp/target/22) 2>/dev/null && return; sleep 1; done
  echo "cible injoignable" >&2; exit 3
}

case "${1:-scan}" in
  keygen)
    [ -s "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C checksec-bastion -f "$KEY"
    echo "clé du bastion : $(ssh-keygen -lf "$KEY.pub")" ;;
  scan)
    prepare_ssh
    exec "${CS[@]}" scan target --user audit -i "$KEY" ;;
  scan-all)
    prepare_ssh
    exec "${CS[@]}" scan-all /app/inventaire.csv --identity "$KEY" ;;
  perimetre)
    exec "${CS[@]}" perimetre --inventaire /app/inventaire.csv ;;
  baseline)
    last=$(ls -1t /reports/*.collect.txt 2>/dev/null | head -1)
    [ -n "$last" ] || { echo "aucune collecte : lancer d'abord labctl scan" >&2; exit 3; }
    exec "${CS[@]}" baseline "$last" --note "${2:-Validation du laboratoire}" ;;
  *)
    exec "${CS[@]}" "$@" ;;
esac
