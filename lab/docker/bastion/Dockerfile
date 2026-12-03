# Bastion du laboratoire : client SSH + analyseur check_sec (aucune dépendance Python).
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY checksec/ /app/checksec/
COPY collector/ /app/collector/
COPY lab/docker/bastion/labctl.sh /usr/local/bin/labctl
COPY lab/docker/inventaire.csv /app/inventaire.csv
RUN sed -i 's/\r$//' /usr/local/bin/labctl /app/collector/*.sh && chmod 0755 /usr/local/bin/labctl

ENTRYPOINT ["labctl"]
CMD ["scan"]
