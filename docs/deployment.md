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
export CORPSEC_SOURCE_COMMIT=$(git rev-parse HEAD)
docker compose build --pull
docker compose up -d
```

The Compose file uses Linux host networking so the application can bind the Debian host's loopback interface directly. It runs as UID/GID 10001, drops all capabilities, disables privilege escalation and core dumps, uses a read-only image filesystem, and mounts only the text state and public output persistently.

Before any operation that handles a CA private key, disable swap and hibernation or ensure they
are protected by full-disk encryption. Disable crash dumps and secret-bearing VM snapshots;
review clipboard managers, browser extensions, download directories, backup agents, and password
manager synchronization on the maintenance workstation. A private/incognito browser window and
a reboot are useful hygiene, but neither proves that all memory copies were erased.

From the administrator workstation:

```bash
ssh -L 8443:127.0.0.1:8443 administrator@debian-host
```

Then open `http://127.0.0.1:8443/`. The production profile disables initial setup and reset by default. For the one-time offline ceremony, keep the admin reverse proxy disabled and leave `CORPSEC_EXTERNAL_URL` empty, set `CORPSEC_ENABLE_INITIAL_SETUP=true`, restart, complete setup, capture both encrypted CA keys from the one-time response, export a full maintenance status bundle, then set it back to `false`, configure the reverse proxy settings, and restart the container. Never enable reset in production.

Review the generated public PKI HTML document at `pki-public/index.html` before publishing it and confirm its footer lists the primary and only the configured mirror, if any. Do not correct a mismatch only by hand-editing that generated file: publication rebuilds overwrite it, and the certificate AIA, CRL Distribution Point, and policy URLs were fixed from the setup values when each certificate was issued.

After every mutation, use Maintenance to download both the full maintenance status bundle and the
independent state checkpoint. Keep the full bundle and its HMAC secret private, and retain the
checkpoint separately from the bundle. The checkpoint values are the Root CA SHA-256 fingerprint,
the state revision, and the semantic state digest.

Root CRL refresh is intentionally absent from the web interface. On the disconnected Root CA system, import a reviewed full maintenance status bundle, configure the state and public paths, and run `document-signing-pki refresh-root-crl --offline`. Paste the encrypted Root key through standard input and enter its passphrase at the interactive prompt. Independently verify the resulting CRL, export a new full maintenance status bundle, then import that bundle on the administrative host. Transfer public files separately only when publishing them.

For recovery onto an empty production host, configure `CORPSEC_RECOVERY_PKI_ID` and
`CORPSEC_RECOVERY_CHECKPOINT=REVISION:semantic_sha256` from the independently retained checkpoint
before importing. The import requires both values and rejects a different PKI or a bundle that does
not contain the retained checkpoint. An initialized host additionally requires the incoming bundle
to descend from its current state checkpoint; a higher revision alone is not sufficient.

## Trusted-LAN HTTPS access

For LAN access, keep the application on loopback and place an organization-controlled reverse proxy on the same Debian host. Configure TLS at the proxy and set all of:

```text
CORPSEC_EXTERNAL_URL=https://pki-admin.example.org
CORPSEC_TRUST_FORWARDED_PROTO=true
CORPSEC_TRUSTED_HOSTS=pki-admin.example.org
CORPSEC_ADMIN_USERNAME=pki-admin
CORPSEC_ADMIN_PASSWORD_HASH=<interactive Argon2 result>
CORPSEC_SESSION_SECRET=<random session-signing secret>
CORPSEC_MAINTENANCE_BUNDLE_SECRET=<separate random bundle-authentication secret>
```

Create the password hash interactively with `document-signing-pki hash-password`. When copying its Argon2 result into a Docker Compose environment file, replace every `$` with `$$`; Compose otherwise treats it as variable interpolation. Generate the session and maintenance-bundle secrets separately with at least 32 random characters; neither is a CA key. Keep the maintenance-bundle secret available to a replacement maintenance host. Never configure a CA key or key passphrase in `.env`.

The application rejects non-loopback startup without trusted host names. `CORPSEC_TRUST_FORWARDED_PROTO=true` is accepted only when the application itself remains loopback-bound; the proxy must be the only network-facing component. The reverse proxy must:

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
python -m pip install --no-deps --require-hashes -r build-requirements.lock
python -m pip install -e '.[dev]'
pytest
document-signing-pki serve
```

The server intentionally disables Uvicorn access logs. Application code never logs request bodies.

Bootstrap every new virtual environment with the hash-locked build requirements
before installing other packages. This also replaces pip's bundled CA store.

## Public replication

Only distribute a verified release from a settled store. Never serve the working directory or mirror hidden backup entries. If either root contains `.maintenance-backup-*`, stop and follow [interrupted import recovery](rollout-rollback.md#interrupted-import-preserve-the-evidence). For an approved release, copy the public files unchanged to the web root of each configured host. Retrieve them independently and compare each host against the expected local hashes and CRL fingerprints. Do not use a destructive synchronization option until administrators verify that the destination is dedicated exclusively to this PKI.

The Publication page compares the local public tree against authoritative state, including the
current CRLs, certificate set, status data, and revision. A public bundle from an older revision is
not accepted by an initialized administrative host after a revocation.

The public PKI folders are served by ordinary static hosting; the administration
app does not need to run on those hosts.

`scripts/check_publication.py` is an **internal-test-only utility**, not a production
monitor. Use it only with disposable synthetic publication folders or controlled
internal test endpoints. Do not run it against production stores, copies of production
stores, or deployed production PKI folders/URLs, and do not schedule it as a production
check. This usage restriction is documented, not enforced by production-data detection.

For a synthetic fixture created by the demo command:

```bash
python scripts/check_publication.py --location ./test-output/test-public
```

Production publication verification and CRL reminders require a separately reviewed
operational procedure or tool; this script is not that mechanism.

## Updates

For an initialized PKI, follow the [rollout and rollback guide](rollout-rollback.md) first. Do not reset state or repeat setup.

For the October 2026 public CA incident, see
[CA trust maintenance](security-review.md#2026-10-21-ca-trust-maintenance).
Builds now pin patched pip and check system and bundled Python trust stores.
The separate static test server is managed with `docker-compose.public-test.yml`.

Back up state and public data, run the release tests, review schema/profile changes, build a fresh image, and replace the container. Record the source commit and resulting image digest in the maintenance record. Retain the exact image plus `requirements.lock` and `build-requirements.lock` for offline rollback. The image must never contain `.env`, state, public output from a real organization, or any `.key`, `.p12`, or `.pfx` file.

For a committed release, run `scripts/package-release.sh ./release-material`. It refuses a dirty
worktree, reruns the release gate, verifies that the image label matches `HEAD`, and writes the
source archive, image tarball, manifest, and checksums. Store this output privately with the
upgrade record and retain the previous package for rollback.
