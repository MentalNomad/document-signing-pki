FROM python:3.13-slim

ARG APP_UID=10001
ARG APP_GID=10001

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid ${APP_GID} corpsec \
    && useradd --uid ${APP_UID} --gid ${APP_GID} --create-home --shell /usr/sbin/nologin corpsec

WORKDIR /opt/corpsec-pki
COPY pyproject.toml README.md LICENSE ./
COPY app ./app
RUN python -m pip install . \
    && mkdir -p /var/lib/corpsec-pki /srv/pki-public \
    && chown -R corpsec:corpsec /var/lib/corpsec-pki /srv/pki-public

USER corpsec:corpsec

ENV CORPSEC_STATE_DIR=/var/lib/corpsec-pki \
    CORPSEC_PUBLIC_DIR=/srv/pki-public \
    CORPSEC_BIND_HOST=127.0.0.1 \
    CORPSEC_PORT=8443 \
    CORPSEC_ENVIRONMENT=production

EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8443/healthz', timeout=3).read()"]

CMD ["document-signing-pki", "serve"]
