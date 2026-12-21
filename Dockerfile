# Digest pinned for the linux/amd64 Python 3.13 slim base published on 2026-10-21.
FROM --platform=linux/amd64 python:3.13-slim@sha256:cf50a4f6ac4f026458b08d5222023d700ac806410dff5e9ca8728fa44f2b850f

ARG APP_UID=10001
ARG APP_GID=10001
ARG SOURCE_COMMIT=unknown

LABEL org.opencontainers.image.source="https://github.com/MentalNomad/document-signing-pki" \
      org.opencontainers.image.revision="${SOURCE_COMMIT}" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --gid ${APP_GID} corpsec \
    && useradd --uid ${APP_UID} --gid ${APP_GID} --create-home --shell /usr/sbin/nologin corpsec

WORKDIR /opt/corpsec-pki
RUN dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ca-certificates)" ge 20250419+deb13u1
COPY scripts/check_ca_trust.py /usr/local/lib/corpsec-pki/check_ca_trust.py
COPY pyproject.toml requirements.lock build-requirements.lock README.md LICENSE ./
COPY app ./app
RUN python -m pip install --no-cache-dir --require-hashes \
      --requirement build-requirements.lock --requirement requirements.lock \
    && python -m pip install --no-cache-dir --no-build-isolation --no-deps . \
    && python /usr/local/lib/corpsec-pki/check_ca_trust.py \
    && mkdir -p /var/lib/corpsec-pki /srv/pki-public \
    && chown -R corpsec:corpsec /var/lib/corpsec-pki /srv/pki-public

USER corpsec:corpsec

ENV CORPSEC_STATE_DIR=/var/lib/corpsec-pki \
    CORPSEC_PUBLIC_DIR=/srv/pki-public \
    CORPSEC_BIND_HOST=127.0.0.1 \
    CORPSEC_PORT=8443 \
    CORPSEC_ENVIRONMENT=production \
    CORPSEC_SOURCE_COMMIT=${SOURCE_COMMIT}

EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; host=(os.environ.get('CORPSEC_TRUSTED_HOSTS','').split(',')[0].strip() or '127.0.0.1'); request=urllib.request.Request('http://127.0.0.1:' + os.environ.get('CORPSEC_PORT', '8443') + '/healthz', headers={'Host':host}); urllib.request.urlopen(request, timeout=3).read()"

CMD ["document-signing-pki", "serve"]
