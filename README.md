# Document Signing PKI

Security-focused, self-hosted administration for a private organizational X.509 document-signing PKI. It supports a small Root CA, an Issuing CA, signer certificates, CRLs, and public validation files for signed documents such as PDFs. The operator may be an information officer, PKI custodian, security specialist, IT administrator, corporate secretary, or another authorized maintainer.

Project home: [github.com/MentalNomad/document-signing-pki](https://github.com/MentalNomad/document-signing-pki)

The core security invariant is simple: CA and signer private keys are accepted only for the operation being performed, used in process memory, and are not written to application state, publication files, logs, container layers, or server-side downloads. Newly generated private keys are displayed once and must be captured by the administrator immediately.

This project is still under active development. Do not use it for production keys until you have reviewed the threat model, tested backup/restore, rehearsed offline setup, and accepted the operational constraints.

**[Open the illustrated administrator walkthrough](docs/usage-guide.md)** — follow two test signers from first issuance through renewal, revocation and recovery preview.

**Already operating a PKI?** Read the [rollout and rollback guide](docs/rollout-rollback.md) before changing software. Existing state needs no startup migration, setup ceremony or key replacement. Rehearse with disposable data and obtain explicit approval before production work.

## Quick walkthrough

1. Rehearse in **TEST MODE** with separate disposable storage. In **Initial Setup**, enter the primary publication host and an optional mirror and save both encrypted CA keys immediately. Keep the Root key offline.
2. Choose **Issue** to create a signer credential. Save the one-time key and optional encrypted PKCS#12 file before leaving the result page.
3. Use **Certificates → Renew** to replace a credential. Match the original serial under **Revoke** if it must be retired; renewal alone leaves it active.
4. Check **CRLs** and **Publication**, then distribute and independently verify the files on each configured host. Keep the full maintenance bundle and independent checkpoint private.

![Public validation page showing the original signer certificate revoked and its replacement valid](docs/screenshots/18-public-validation.png)

<details>
<summary>See the administrator’s view of the replacement</summary>

![Inspection of the replacement signer certificate and its publication URLs](docs/screenshots/06-certificate-details.png)

</details>

## What It Does

- Initial Root CA and Document Signing Issuing CA setup.
- Certificate inventory, inspection, and OpenSSL-style verification guidance.
- Signer certificate issuance, renewal/reissue, and revocation.
- Root and Issuing CA CRL generation.
- Public publication folder generation for certs, CRLs, checksums, policy, and status.
- One-time encrypted PKCS#8 private key output.
- Optional encrypted PKCS#12/PFX output for signer credentials.
- Public publication bundle export/import.
- Full maintenance status bundle export/import for private administrative recovery.
- Local reset workflow for disposable/test stores.
- Audit log and checksummed JSON state.

Production defaults disable initial setup and local reset. Enable initial setup only for the
offline ceremony, then disable it again; keep reset disabled in production.

## What It Does Not Do

- It does not store CA private keys.
- It does not store signer private keys.
- It does not store passphrases.
- It does not make the Root CA publicly trusted.
- It does not replace recipient trust configuration. Recipients must trust the Root CA through their OS, PDF validator, enterprise policy, or a deliberate trust process.

## Requirements

### Runtime

- Python `>=3.12`.
- Recommended container runtime: Docker Engine with Docker Compose v2.
- Linux host recommended for production-style deployment.

### Python Packages

Declared in `pyproject.toml`:

- `cryptography>=45,<47` for RSA keys, X.509 certificates, CRLs, signatures, fingerprints, serialization, and PKCS#12.
- `argon2-cffi>=23.1,<26` for administrator password hashing.
- `fastapi>=0.116,<1` for the web application.
- `uvicorn[standard]>=0.35,<1` for the ASGI server.
- `jinja2>=3.1,<4` for HTML templates.
- `itsdangerous>=2.2,<3` for signed session support through Starlette.
- `python-multipart>=0.0.20,<1` for HTML form parsing.

Development extras:

- `pytest`
- `pytest-cov`
- `httpx2`
- `certifi>=2026.10.19` to exclude the compromised eMudhra/emSign trust roots.
- `ruff`

The runtime dependency set used by the container is recorded in `requirements.lock`, including
wheel hashes. `build-requirements.lock` pins the Hatchling build environment and pip by hash. The Dockerfile
pins the Python base image by digest. Rebuilds should record the source commit and resulting
application image digest for rollback.

## Application Layout

```text
app/
  cli.py                 command-line entry point
  config.py              environment-driven settings and deployment guards
  crypto.py              X.509, RSA, CRL, PKCS#12, and verification primitives
  main.py                FastAPI routes and request handling
  publication.py         public file publication builder
  security.py            admin auth, CSRF, login throttling
  service.py             PKI workflows and maintenance bundle logic
  state.py               checksummed state store and audit log
  templates/             HTML templates
  static/                CSS/JS
docs/                    design and deployment notes
tests/                   unit and web tests
Dockerfile
docker-compose.yml
.example.env
```

## State And Publication

There is no SQL database.

The private administrative state lives in:

```text
state/state.json
state/audit.jsonl
state/openssl-export/
```

The public publication files live in:

```text
pki-public/
  ca/
  certs/
  crl/
  policy/
  status/
  SHA256SUMS
  fingerprints.txt
  index.html
```

`state.json` is checksummed and scanned to reject private-key material before persistence. It contains public certificate encodings, counters, revocations, metadata, and continuity information. It should be backed up privately, but it is not a CA private key.

`pki-public/` is intended to be copied unchanged to one or more public static hosts. It should never contain private keys, PFX files, or passphrases.

## Web Hosts

The project has two distinct web surfaces:

1. Admin app
   - FastAPI served by Uvicorn.
   - Default bind: `127.0.0.1:8443`.
   - Intended to run behind HTTPS for non-loopback access.
   - Requires admin username, password hash, and session secret when exposed beyond loopback.

2. Public PKI publication
   - Static files from `pki-public/`.
   - Can be hosted by nginx, Apache, Caddy, S3/static hosting, GitHub Pages-style static hosting, or any ordinary static file server.
   - Certificate AIA and CRL Distribution Point URLs are generated from the primary and optional backup hostnames supplied during setup.

PDF validators generally use the signed PDF, embedded signer certificate, trusted Root CA, Issuing CA cert, and CRL URLs. They do not use `status/certificates.json`; that file is for humans and automation.

### Publication URL customization

In **Initial Setup**, enter a primary hostname such as `pki.example.org` without a scheme or path. Leave the backup blank to publish at one host. Neither field has a default.

**If the primary is not highly available, we recommend mirroring to a second independent host** such as `backup-pki.example.org`. Publish identical files to each host and check each one; validators may not try an alternate URL.

Review `pki-public/index.html` before deployment. Its footer should list the configured publication host or hosts. This list describes the intended destinations; it does not verify delivery.

The same setup values are embedded in certificate AIA, CRL Distribution Point, and policy URLs. Do not change only the generated HTML: `pki-public/index.html` is overwritten during publication rebuilds, and an HTML edit cannot alter URLs already embedded in certificates. To change publication hosts after certificates have been issued, follow an approved migration/reissuance procedure.

## Configuration

Copy the example environment file and edit it:

```bash
cp .example.env .env
```

Important variables:

```text
CORPSEC_BIND_HOST
CORPSEC_PORT
CORPSEC_STATE_HOST_PATH
CORPSEC_PUBLIC_HOST_PATH
CORPSEC_EXTERNAL_URL
CORPSEC_TRUST_FORWARDED_PROTO
CORPSEC_TRUSTED_HOSTS
CORPSEC_ADMIN_USERNAME
CORPSEC_ADMIN_PASSWORD_HASH
CORPSEC_SESSION_SECRET
CORPSEC_MAINTENANCE_BUNDLE_SECRET
CORPSEC_RECOVERY_PKI_ID
CORPSEC_RECOVERY_CHECKPOINT
CORPSEC_ENABLE_INITIAL_SETUP
CORPSEC_ENABLE_RESET
```

Generate an admin password hash:

```bash
document-signing-pki hash-password
```

When placing the resulting Argon2 hash in a Docker Compose environment file,
replace every `$` with `$$`. Compose otherwise interprets dollar-delimited
segments as variable references before starting the container.

Generate a session secret:

```bash
openssl rand -hex 32
```

Generate a separate maintenance-bundle authentication secret with the same command and set it as `CORPSEC_MAINTENANCE_BUNDLE_SECRET`. Preserve it in approved secret storage; a replacement maintenance host needs the same value to verify and import full maintenance bundles.

After each maintenance session, download the independent state checkpoint alongside the full
maintenance bundle. It records the Root CA fingerprint, state revision, and authoritative-state
digest. On an empty production recovery host, set `CORPSEC_RECOVERY_PKI_ID` and
`CORPSEC_RECOVERY_CHECKPOINT=REVISION:semantic_sha256` from that separately retained checkpoint
before importing the full bundle. The HMAC secret authenticates the archive; the independent
checkpoint prevents an empty host from accepting an authentic but stale or unrelated archive.

For non-loopback access, configure all of:

```text
CORPSEC_EXTERNAL_URL=https://your-admin-host.example
CORPSEC_TRUSTED_HOSTS=your-admin-host.example
CORPSEC_ADMIN_USERNAME=...
CORPSEC_ADMIN_PASSWORD_HASH=...
CORPSEC_SESSION_SECRET=...
```

`CORPSEC_TRUSTED_HOSTS` is a comma-separated allow-list for the `Host` header. Do not use
`*` for an administrative deployment. `CORPSEC_TRUST_FORWARDED_PROTO` may be enabled only
when the app is loopback-bound behind the trusted reverse proxy.

## Docker

Create persistent directories owned by the container UID/GID:

```bash
mkdir -p state pki-public
sudo chown -R 10001:10001 state pki-public
```

Start the app:

```bash
docker compose up --build -d
```

View logs:

```bash
docker compose logs -f
```

Stop:

```bash
docker compose down
```

The default Compose file uses:

- host networking;
- non-root UID/GID `10001:10001`;
- read-only container root filesystem;
- dropped Linux capabilities;
- `no-new-privileges`;
- disabled core dumps;
- tmpfs for `/tmp`;
- explicit persistent mounts for state and public output.
- 512 MiB memory and one CPU by default, with bounded JSON-file logging; override these limits
  only after reviewing the host capacity.

## Local Python Development

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --no-deps --require-hashes -r build-requirements.lock
python -m pip install -e '.[dev]'
pytest
document-signing-pki serve
```

Default development URL:

```text
http://127.0.0.1:8443/
```

Useful commands:

```bash
document-signing-pki hash-password
document-signing-pki verify-store
document-signing-pki rebuild-publication
document-signing-pki demo --output ./test-output --fast
document-signing-pki refresh-root-crl --offline
# Internal tests only; use synthetic output from the demo above.
python scripts/check_publication.py --location ./test-output/test-public
scripts/release-test.sh
scripts/package-release.sh ./release-material
```

`document-signing-pki` is the canonical command. The historical `corpsec-pki` command and `CORPSEC_` environment-variable prefix remain available for configuration compatibility.

## Operating Model

For a first run, rehearse [initial setup](#initial-setup), [signer issuance and
renewal](#issuance-and-renewal), and [revocation](#revocation) with a disposable
test PKI. Then check [publication files](#public-validation-files) and rehearse
[maintenance bundle recovery](#maintenance-bundles) on a separate test store.

### Initial Setup

Initial setup creates:

- Root CA certificate and encrypted private key.
- Document Signing Issuing CA certificate and encrypted private key.
- Initial Root CA CRL.
- Initial Issuing CA CRL.
- Public publication files.
- Administrative state.

The CA private keys are displayed once. If you close the page or lose the browser response before saving them, the private keys are unrecoverable from the app.

Recommended production practice:

- Use a fresh, isolated signing/maintenance VM.
- Keep the Root CA offline except for Root CRL maintenance.
- Capture CA private keys directly into a secure password manager or equivalent secret store.
- Export and securely store a full maintenance status bundle after every maintenance session.
- Reboot or destroy the maintenance VM after secret-bearing operations if that is part of your operational policy.

### Issuance And Renewal

Signer issuance requires the Issuing CA private key and passphrase for that operation. The app validates that the key matches the Issuing CA certificate, signs the new signer certificate, commits the record, rebuilds public files, and displays the signer private key once.

Renewal generates a fresh key by default. Reuse requires a matching renewal source and is refused if **any** signer certificate with that public key has a `keyCompromise` revocation. A fresh-key replacement remains possible.

### Revocation

For **Key compromise**, review every listed serial: the app includes all unrevoked signer certificates sharing the selected public keys, including expired certificates and renewals. Other reasons apply only to the selected serials. Existing revocations retain their original reason and date. Confirmation requires the Issuing CA key and passphrase. The app records the affected serials together and signs one new local Issuing CA CRL.

On older stores, **compromised key** means a related certificate was revoked for compromise but this serial is not on the CRL. Do not use it. The dashboard and `verify-store` flag the gap without changing state. Obtain incident-response approval to review and revoke the remaining serials explicitly. A rebuild updates the public status label; it does not revoke certificates.

**Local is not public.** If rebuilding the local files fails after revocation, the new CRL is still in state. Withhold the files, resolve the failure and rebuild from state; do not undo or repeat the revocation. **Publication** reports local consistency only. The app neither uploads nor checks public hosts. After authorized distribution, independently compare each host's served CRL with the expected SHA-256 fingerprint, check its signature, number, validity and affected serials, and record the result per host.

Root CRL refresh is intentionally a CLI-only offline workflow:

```bash
document-signing-pki refresh-root-crl --offline
```

## Maintenance Bundles

If an import reports **Import recovery required**, stop writes and distribution. Preserve both working directories, including hidden `.maintenance-backup-*` entries. Do not retry, reset or downgrade. Follow the [interrupted import procedure](docs/rollout-rollback.md#interrupted-import-preserve-the-evidence).

The `Maintenance` page supports four bundle workflows.

### Public Publication Bundle

This ZIP contains public-only files from `pki-public/`:

- CA certs
- signer certs
- CRLs
- `SHA256SUMS`
- `fingerprints.txt`
- public status JSON
- policy and index pages

Use this to move or mirror public files to a public host. The import path verifies ZIP safety, required files, checksums, and private-key markers.

### Full Maintenance Status Bundle

Unlike the public bundle, this private ZIP preserves the records needed to resume administration:

- `state.json`: CA configuration, certificate records, serial and CRL counters, revocations, CRL history and revision history.
- `audit.jsonl` when present: the administrative event log, including operations, actors, times and outcomes.
- `manifest.json`: PKI identity, schema version, revision, state digest and bundle authentication data.

It is intended for private backup, administrator transfer, or recovery to a replacement signing VM. It is scanned for private-key markers before export and import, but it still contains sensitive operational metadata and should be stored securely.

The bundle is authenticated with `CORPSEC_MAINTENANCE_BUNDLE_SECRET`. Keep this secret outside the bundle and make it available through the approved secret-management process on every recovery or replacement maintenance host.

Export a full maintenance status bundle and the independent state checkpoint after every completed
maintenance session. An initialized host accepts a higher revision only when its current state
checkpoint appears in the incoming bundle's continuity history. An empty production recovery host
also requires `CORPSEC_RECOVERY_PKI_ID` and `CORPSEC_RECOVERY_CHECKPOINT` from that separately
retained checkpoint.

Full maintenance imports first show a preview of the incoming PKI identity, revision, certificate
count, CRL count, and revocation count. Confirming the preview sends the same file digest with the
import; a changed upload is rejected.

`scripts/check_publication.py` is for **internal tests with synthetic PKI data only**.
Do not use it against production stores, copies of production stores, or deployed
production PKI folders/URLs. It is not a production monitoring tool and is not run
automatically by the administration app. Any URL inputs must be controlled internal
test endpoints. The script does not automatically identify production data.

```bash
python scripts/check_publication.py --location ./test-output/test-public
```

It checks synthetic publication checksums, signatures, chain order, and CRL expiry.
Exit status `2` indicates a test CRL is inside the warning window; `1` indicates
verification failure. Production publication verification requires a separately
reviewed operational procedure or tool.

After a reviewed commit, `scripts/package-release.sh` runs the release gate and retains the exact
source archive and tested container image for offline rollback. It requires a clean worktree and
writes a manifest plus `SHA256SUMS`; keep that output with the release record.

## Reset

The `Maintenance` page includes a destructive local reset. It deletes the contents of the configured state and public directories while preserving the top-level bind-mounted directories.

The reset requires typing:

```text
DELETE LOCAL PKI STATE
```

Do not reset a production store unless you have verified backups of:

- Root CA private key and passphrase;
- Issuing CA private key and passphrase;
- latest full maintenance status bundle;
- public publication bundle or deployed public files.

## Public Validation Files

Important public files:

```text
ca/root-ca.cer
ca/root-ca.pem
ca/document-signing-ca.cer
ca/document-signing-ca.pem
ca/chain.pem
crl/root-ca.crl
crl/document-signing-ca.crl
certs/*.cer
certs/*.pem
SHA256SUMS
fingerprints.txt
status/certificates.json
```

For PDF validation, the signer certificate is normally embedded in the PDF. Validators need a trusted Root CA, the Issuing CA certificate, and current CRLs either embedded in the PDF/LTV data or fetched from the CRL Distribution Point URLs.

## Security Notes

- The app refuses to persist obvious private-key PEM markers.
- Public publication refuses `.key`, `.p12`, `.pfx`, and private-key PEM content.
- Admin POST routes use CSRF tokens.
- Non-loopback binding requires configured authentication and HTTPS external URL.
- Session cookies are marked secure when `CORPSEC_EXTERNAL_URL` is configured.
- Initial setup is restricted to loopback unless explicitly running in test mode.
- Operation logs shown in the UI are sanitized and do not include private keys or passphrases.

## Testing

Run the test suite:

```bash
pytest
```

Focused tests:

```bash
pytest tests/test_core.py
pytest tests/test_bundles.py
pytest tests/test_web.py
pytest tests/test_shared_keys.py tests/test_rollback.py tests/test_publication_status.py
```

The last command exercises shared-key revocation, recovery after interrupted imports and the distinction between local files and remote delivery. It uses disposable stores and in-process web requests. For an existing installation, also rehearse the [upgrade and rollback procedure](docs/rollout-rollback.md) with synthetic data.

Run linting:

```bash
ruff check .
```

## Production Checklist

Before production use:

- Review `THREAT_MODEL.md`.
- Review `SECURITY.md`.
- Review `docs/deployment.md`.
- Rehearse initial setup offline.
- Rehearse signer issuance and revocation.
- Rehearse public publication hosting.
- Rehearse full maintenance export/import on a separate VM.
- Rehearse backup restoration.
- Verify recipient PDF validation behavior.
- Decide how recipients will trust the Root CA.
- Disable initial setup after the production PKI is created, unless your operating procedure requires it.

## License

Released under the [MIT License](LICENSE). Preserve the copyright and license notice when redistributing the software.
