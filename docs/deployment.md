# Debian deployment

## Local-only default

The safest normal arrangement is an encrypted Debian administrative host reached through Remote SSH. The service listens at `127.0.0.1:8443`; an administrator uses an SSH tunnel and opens the loopback URL locally. It is never exposed directly to the Internet.

Prepare writable host directories for the non-root container:

```bash
mkdir -p state pki-public
sudo chown 10001:10001 state pki-public
chmod 700 state
chmod 755 pki-public
cp .example.env .env
docker compose build
docker compose up -d
```

The Compose file uses Linux host networking so the application can bind the Debian host's loopback interface directly. It runs as UID/GID 10001, drops all capabilities, disables privilege escalation and core dumps, uses a read-only image filesystem, and mounts only the text state and public output persistently.

From the administrator workstation:

```bash
ssh -L 8443:127.0.0.1:8443 administrator@debian-host
```

Then open `http://127.0.0.1:8443/`. Perform initial setup only in an offline maintenance window. Before submitting setup, fill the two required, intentionally blank publication-host fields with the real PKI hostnames. Capture both encrypted CA keys from the one-time response, export a full maintenance status bundle, then set `CORPSEC_ENABLE_INITIAL_SETUP=false` in `.env` and restart the container.

Review the generated public PKI HTML document at `pki-public/index.html` before publishing it and confirm its “Published identically at” statement contains those same two hosts. Do not correct a mismatch only by hand-editing that generated file: publication rebuilds overwrite it, and the certificate AIA, CRL Distribution Point, and policy URLs were fixed from the setup values when each certificate was issued.

Root CRL refresh is intentionally absent from the web interface. On the disconnected Root CA system, import a reviewed full maintenance status bundle, configure the state and public paths, and run `document-signing-pki refresh-root-crl --offline`. Paste the encrypted Root key through standard input and enter its passphrase at the interactive prompt. Independently verify the resulting CRL, export a new full maintenance status bundle, then import that bundle on the administrative host. Transfer public files separately only when publishing them.

## Trusted-LAN HTTPS access

For LAN access, keep the application on loopback and place an organization-controlled reverse proxy on the same Debian host. Configure TLS at the proxy and set all of:

```text
CORPSEC_EXTERNAL_URL=https://pki-admin.example.org
CORPSEC_TRUST_FORWARDED_PROTO=true
CORPSEC_ADMIN_USERNAME=pki-admin
CORPSEC_ADMIN_PASSWORD_HASH=<interactive Argon2 result>
CORPSEC_SESSION_SECRET=<random session-signing secret>
CORPSEC_MAINTENANCE_BUNDLE_SECRET=<separate random bundle-authentication secret>
```

Create the password hash interactively with `document-signing-pki hash-password`. When copying its Argon2 result into a Docker Compose environment file, replace every `$` with `$$`; Compose otherwise treats it as variable interpolation. Generate the session and maintenance-bundle secrets separately with at least 32 random characters; neither is a CA key. Keep the maintenance-bundle secret available to a replacement maintenance host. Never configure a CA key or key passphrase in `.env`.

The reverse proxy must:

- accept only trusted-LAN source ranges;
- redirect HTTP to HTTPS or refuse HTTP;
- proxy to `127.0.0.1:8443`;
- set `X-Forwarded-Proto: https`;
- allow the application’s 16 MiB maintenance-bundle upload limit and reject larger requests;
- avoid request-body logging;
- preserve the application's no-store and CSP headers;
- use an organization-approved TLS certificate and configuration.

Test authentication, CSRF rejection, logout, and all security headers before allowing LAN traffic. Do not publish this administration service at either public PKI hostname; those hosts receive only the static public directory.

## Native Debian development

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
pytest
document-signing-pki serve
```

The server intentionally disables Uvicorn access logs. Application code never logs request bodies.

## Public replication

Mirror the complete `pki-public/` directory unchanged to the web root of both publication hosts. Confirm matching `SHA256SUMS` and matching hashes for the two `.cer` and two `.crl` files. Do not use a destructive synchronization option until administrators verify that the destination is dedicated exclusively to this PKI.

## Updates

Back up state and public data, run the release tests, review schema/profile changes, build a fresh image, and replace the container. The image must never contain `.env`, state, public output from a real organization, or any `.key`, `.p12`, or `.pfx` file.
