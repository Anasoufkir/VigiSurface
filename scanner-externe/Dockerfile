FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH=/opt/venv/bin:$PATH \
    VS_DATA_DIR=/app/data \
    VS_TLS_CERT=/app/data/tls/cert.pem \
    VS_TLS_KEY=/app/data/tls/key.pem \
    VS_COLLECTEUR=/app/collector/audit-collect.sh

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3.12 python3.12-venv nmap openssh-client \
    libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core openssl ca-certificates tini \
 && rm -rf /var/lib/apt/lists/* \
 && python3.12 -m venv /opt/venv \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin vigi

# Contexte de construction : racine du dépôt (check_sec y est partagé avec la plateforme)
WORKDIR /app
COPY pyproject.toml README.md /app/checksec-src/
COPY checksec /app/checksec-src/checksec
COPY collector/audit-collect.sh /app/collector/audit-collect.sh
COPY scanner-externe/pyproject.toml scanner-externe/README.md ./
COPY scanner-externe/src ./src
RUN pip install /app/checksec-src . && rm -rf /app/checksec-src && mkdir -p /app/data && chown vigi:vigi /app/data

COPY scanner-externe/docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

USER vigi
EXPOSE 4443
VOLUME ["/app/data"]
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import ssl,urllib.request;urllib.request.urlopen('https://127.0.0.1:4443/sante',context=ssl._create_unverified_context(),timeout=4)"
ENTRYPOINT ["tini", "--", "entrypoint.sh"]
CMD ["vigisurface", "web", "--port", "4443"]
