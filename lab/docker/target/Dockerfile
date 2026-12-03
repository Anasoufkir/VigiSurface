# Cible du laboratoire : Debian 12 avec SSH et un service web exposé (nginx).
FROM debian:12

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server sudo procps iproute2 nginx cron netcat-openbsd python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && sed -i '/listen \[::\]/d' /etc/nginx/sites-available/default   # IPv6 souvent absent sous Docker

# Même procédure que sur un vrai serveur : collecteur + script d'installation relu
COPY collector/ /opt/checksec/collector/
COPY deploy/ /opt/checksec/deploy/
COPY lab/docker/target/entrypoint.sh /entrypoint.sh
COPY lab/docker/target/compromise.sh /lab/compromise.sh
# Supprime d'éventuels retours chariot Windows (clone sous Windows) puis rend exécutable
RUN sed -i 's/\r$//' /entrypoint.sh /lab/compromise.sh /opt/checksec/deploy/*.sh /opt/checksec/collector/*.sh \
 && chmod 0755 /entrypoint.sh /lab/compromise.sh /opt/checksec/deploy/*.sh

EXPOSE 22 80
ENTRYPOINT ["/entrypoint.sh"]
