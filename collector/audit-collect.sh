#!/usr/bin/env bash
# =============================================================================
# check_sec — collecteur sans agent, LECTURE SEULE
# -----------------------------------------------------------------------------
# * N'écrit RIEN sur le disque, n'installe rien, ne lance aucun démon.
# * Ne modifie aucune configuration, ne rafraîchit pas les dépôts (pas d'apt update).
# * Ne fait sortir AUCUN secret : pas d'empreinte de mot de passe (seulement
#   l'état "défini / vide / verrouillé"), pas de clé privée.
# * Tourne en priorité minimale (nice 19, ionice idle) avec un délai max par commande.
# * Imprime des sections "@@@SECTION <nom>" sur la sortie standard ; l'analyse
#   est faite ailleurs (bastion), jamais sur le serveur de production.
#
# Usage recommandé : appelé via une clé SSH "command=" + une règle sudo dédiée
# (voir deploy/). Peut aussi être envoyé par stdin sans sudo (couverture réduite).
# =============================================================================
set -u
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

COLLECTOR_VERSION="1.0.0"
T="${CHECKSEC_TIMEOUT:-300}"          # délai max par commande (secondes)
INTEGRITY="${CHECKSEC_INTEGRITY:-1}"  # 0 pour sauter dpkg --verify / rpm -Va (IO plus lourdes)

PRE=(nice -n 19)
command -v ionice  >/dev/null 2>&1 && PRE+=(ionice -c3)
command -v timeout >/dev/null 2>&1 && PRE+=(timeout "$T")

has()  { command -v "$1" >/dev/null 2>&1; }
run()  { "${PRE[@]}" "$@" 2>/dev/null || true; }
sec()  { printf '\n@@@SECTION %s\n' "$1"; }
dumpf() { # dumpf <fichier>... : affiche chaque fichier lisible précédé d'un en-tête
  local f
  for f in "$@"; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    printf '@@@FILE %s\n' "$f"
    cat -- "$f" 2>/dev/null
    printf '\n'
  done
}
owner_pkg() { # paquet propriétaire d'un fichier (gère usrmerge)
  local p="$1" r=""
  if has dpkg-query; then
    r=$(dpkg-query -S "$p" 2>/dev/null | head -1 | cut -d: -f1)
    [ -z "$r" ] && r=$(dpkg-query -S "${p#/usr}" 2>/dev/null | head -1 | cut -d: -f1)
  elif has rpm; then
    r=$(rpm -qf --qf '%{NAME}\n' "$p" 2>/dev/null | head -1)
    case "$r" in *"not owned"*) r="";; esac
  fi
  printf '%s' "$r"
}

# --------------------------------------------------------------------- meta --
sec meta
echo "collector_version=$COLLECTOR_VERSION"
echo "collected_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "hostname=$(hostname 2>/dev/null)"
echo "uid=$(id -u)"
echo "integrity_enabled=$INTEGRITY"
if has dpkg-query; then echo "pkg_manager=dpkg"; elif has rpm; then echo "pkg_manager=rpm"; else echo "pkg_manager=none"; fi

sec os_release
cat /etc/os-release 2>/dev/null

# ------------------------------------------------------------------- noyau --
sec kernel
echo "running=$(uname -r)"
echo "arch=$(uname -m)"
echo "uptime_seconds=$(cut -d' ' -f1 /proc/uptime 2>/dev/null)"

sec kernels_installed   # noyaux présents dans /boot, du plus ancien au plus récent
ls -1 /boot 2>/dev/null | sed -n 's/^vmlinuz-//p' | grep -v -e rescue -e '^$' | sort -V

sec reboot_required
if [ -e /var/run/reboot-required ]; then
  echo "flag=1"
  sed 's/^/pkg=/' /var/run/reboot-required.pkgs 2>/dev/null
elif has needs-restarting; then
  run needs-restarting -r >/dev/null; echo "needs_restarting_rc=$?"
fi

# ----------------------------------------------------------------- paquets --
sec packages
if has dpkg-query; then
  # statut  nom  version  paquet-source  version-source  arch
  run dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Architecture}\n' \
    | awk -F'\t' '$1 ~ /^ii/ {print "deb\t"$2"\t"$3"\t"$4"\t"$5"\t"$6}'
elif has rpm; then
  run rpm -qa --qf 'rpm\t%{NAME}\t%|EPOCH?{%{EPOCH}}:{0}|:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t\t%{ARCH}\n'
fi

sec security_updates     # mises à jour de sécurité connues de l'éditeur (sans réseau, cache local)
if has apt-get; then
  lists_ts=$(stat -c %Y /var/lib/apt/lists/*Release /var/lib/apt/lists/*InRelease 2>/dev/null | sort -n | tail -1)
  echo "apt_lists_mtime=${lists_ts:-0}"
  run apt-get -s -o Debug::NoLocking=1 dist-upgrade | grep '^Inst ' | sed 's/^/apt /'
elif has dnf; then
  run dnf -C -q --security updateinfo list | sed 's/^/dnf /'
elif has yum; then
  run yum -C -q --security updateinfo list | sed 's/^/yum /'
fi

# --------------------------------------------------- exposition réseau -----
sec listening
if has ss; then run ss -H -tulpn; elif has netstat; then run netstat -tulpn; fi

sec listening_procs      # pid  binaire  paquet-propriétaire
if has ss; then
  for pid in $(ss -H -tulpn 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -un); do
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
    printf '%s\t%s\t%s\n' "$pid" "$exe" "$(owner_pkg "${exe% (deleted)}")"
  done
fi

# ---------------- processus utilisant des binaires/bibliothèques remplacés --
sec stale_processes      # pid  comm  exe  fichier-supprimé
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  exe=$(readlink "$d/exe" 2>/dev/null) || continue
  comm=$(cat "$d/comm" 2>/dev/null)
  case "$exe" in *" (deleted)") printf '%s\t%s\t%s\t%s\n' "$p" "$comm" "$exe" "${exe% (deleted)}";; esac
  grep -F '(deleted)' "$d/maps" 2>/dev/null | awk '{print $6}' | grep -E '\.so(\.|$)' | sort -u |
    while read -r lib; do printf '%s\t%s\t%s\t%s\n' "$p" "$comm" "$exe" "$lib"; done
done

# ------------------------------------------------------------------ comptes --
sec passwd
cat /etc/passwd 2>/dev/null
sec group
cat /etc/group 2>/dev/null
sec account_status       # nom  état (set|empty|locked) — l'empreinte ne quitte jamais le serveur
[ -r /etc/shadow ] && awk -F: '{s=$2; st=(s==""?"empty":(s ~ /^[!*]/?"locked":"set")); print $1"\t"st}' /etc/shadow

sec sudoers
dumpf /etc/sudoers /etc/sudoers.d/*

sec ssh_keys             # utilisateur  fichier  empreinte  ligne-normalisée-hash
while IFS=: read -r user _ _ _ _ home _; do
  for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [ -r "$f" ] || continue
    grep -vE '^\s*(#|$)' "$f" 2>/dev/null | while read -r line; do
      fp=$(printf '%s\n' "$line" | ssh-keygen -lf - 2>/dev/null | awk '{print $2}')
      h=$(printf '%s' "$line" | sha256sum | cut -c1-16)
      printf '%s\t%s\t%s\t%s\n' "$user" "$f" "${fp:-?}" "$h"
    done
  done
done < /etc/passwd

sec sshd_effective
has sshd && run sshd -T

# ------------------------------------------------------------- persistance --
sec cron
dumpf /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/* /etc/anacrontab

sec systemd_units        # unités définies localement (/etc) : hash + nom
for f in /etc/systemd/system/*.service /etc/systemd/system/*.timer /etc/systemd/system/*/*.service; do
  [ -f "$f" ] && printf '%s\t%s\n' "$(sha256sum "$f" 2>/dev/null | cut -c1-64)" "$f"
done
sec systemd_enabled
has systemctl && run systemctl list-unit-files --type=service,timer --state=enabled --no-legend --no-pager

sec ld_preload
[ -s /etc/ld.so.preload ] && cat /etc/ld.so.preload

sec file_hashes          # fichiers critiques
for f in /etc/passwd /etc/group /etc/shadow /etc/sudoers /etc/ssh/sshd_config /etc/hosts \
         /etc/ld.so.preload /etc/crontab /etc/profile /etc/bash.bashrc /etc/rc.local /etc/pam.d/* \
         /usr/bin/sudo /usr/sbin/sshd /usr/bin/ssh /usr/bin/passwd /usr/bin/login /bin/login \
         /usr/bin/ps /bin/ps /usr/bin/ls /bin/ls /usr/bin/ss /usr/sbin/ss /usr/bin/netstat /usr/bin/top; do
  [ -f "$f" ] && [ ! -L "$f" ] && sha256sum "$f" 2>/dev/null
done

# ---------------- intégrité par rapport aux empreintes de l'éditeur ---------
sec integrity
if [ "$INTEGRITY" = "1" ]; then
  if has dpkg; then echo "tool=dpkg --verify"; run dpkg --verify
  elif has rpm; then echo "tool=rpm -Va"; run rpm -Va --nomtime
  fi
else
  echo "tool=skipped"
fi

# ---------------- couverture : ce que le gestionnaire de paquets ne voit pas -
sec unmanaged_software
for d in /usr/local/bin /usr/local/sbin /opt; do
  [ -d "$d" ] && run find "$d" -maxdepth 4 -type f -perm -u+x | head -300
done
run find /opt /srv /usr/local /var/lib -maxdepth 6 -type f \( -name '*.jar' -o -name '*.war' \) | head -200

sec containers
if has docker; then
  run docker ps --format '{{.ID}}\t{{.Image}}\t{{.Names}}'
fi
if has podman; then
  run podman ps --format '{{.ID}}\t{{.Image}}\t{{.Names}}'
fi

printf '\n@@@END\n'
