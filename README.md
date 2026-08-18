# Corporate Secretary PKI Administration

Security-focused, self-hosted administration for the private X.509 document-signing hierarchy defined in the supplied Corporate Secretary PKI Manual.

The application is under active development and is **not yet approved for production keys**. Its defining invariant is that CA and signer private keys are used in RAM only and are never written to application state, publication files, logs, temporary files, container layers, or server-side downloads.

An issuance record is committed before its one-time private-key response is rendered. If the process, browser, or network fails in that narrow interval, the certificate remains recorded but its private key is unrecoverable; issue a replacement and explicitly revoke the orphaned certificate.

The default service binds to localhost. The finished repository will provide:

- offline-capable initial Root and Issuing CA setup;
- certificate inventory and inspection;
- signer issuance, renewal/reissue, and revocation;
- CRL generation and dual-host publication artifacts;
- one-time encrypted PKCS#8 and optional PKCS#12 output;
- a disposable test PKI and secret non-persistence tests;
- Docker Compose and Debian deployment guidance.

Design decisions and current security boundaries are documented in [THREAT_MODEL.md](THREAT_MODEL.md) and [docs/architecture.md](docs/architecture.md).

## Storage

There is no SQL database. A small, checksummed `state.json` snapshot is authoritative for public certificate encodings, serial and CRL counters, revocations, and metadata. Updates are serialized by an exclusive lock and replace the whole snapshot atomically. `audit.jsonl` is append-only, and OpenSSL-compatible `index.txt`, `serial`, and `crlnumber` files are generated recovery views.

## Debian development

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
pytest
corpsec-pki demo --output ./test-output --fast
corpsec-pki serve
```

The default URL is `http://127.0.0.1:8443/`. Use initial setup only during an offline, loopback-only maintenance session.

Other commands:

```text
corpsec-pki hash-password
corpsec-pki verify-store
corpsec-pki rebuild-publication
corpsec-pki refresh-root-crl --offline
scripts/release-test.sh
```

## Containers

Copy `.example.env` to `.env`, create `state/` and `pki-public/` owned by UID/GID 10001, and run `docker compose up --build`. The Debian-targeted Compose configuration uses host networking while retaining loopback-only binding, a non-root user, read-only root filesystem, no Linux capabilities, no-new-privileges, disabled core dumps, and explicit persistent mounts.

See [deployment](docs/deployment.md), [LibreOffice signing](docs/libreoffice-signing.md), [disaster recovery](docs/disaster-recovery.md), and [emergency CA replacement](docs/emergency-ca-replacement.md) before production use.

## Development status

Do not supply real private keys until the full test suite, OpenSSL interoperability checks, Docker secret scans, deployment review, offline setup rehearsal, backup restoration, and recipient-acceptance review have completed successfully.
