# Security review

## 2026-10-21 CA Trust Maintenance

Completed the remaining eMudhra trust-store updates. The two PKI application
containers already had fixed system CAs and certifi from the preceding rebuild,
but pip 26.2.1 still bundled affected certificates. Updated pip to 26.2.2 in
both application containers, the public test server image, and `keys/.venv`.
The native environment retains certifi 2026.10.19. Host Debian pip is unchanged.

The deployed images were patched with `Dockerfile.ca-update`, based on the
exact existing images, without changing application code. The production and
test PKI Compose configurations, credentials, mounts, users, read-only root
filesystems, and security restrictions were verified unchanged. The separate
static test server now runs as the unprivileged `nobody` user with a read-only
root filesystem, no capabilities, no-new-privileges, and bounded resources.
State and publication tree checksums matched before and after maintenance. No
production CA keys or issued certificates were rotated or modified.

The test HTTPS certificate had expired on September 7. Renewed only
`test-runtime/certs/dev.crt` using its existing TLS key, retaining its subject
and SANs. It is valid until October 21, 2027. A copy of the previous public
certificate is `dev.crt.before-ca-20261021`; no private key was copied. A browser
may need to trust the renewed self-signed test certificate again.

Verification covered offline fingerprints and live rejection of both compromised
test chains using system, certifi, and pip-vendored bundles wherever installed.
Legitimate PyPI TLS connections succeed. Production health/login/CSS, test HTTPS
health/login, the public static server, and the transcript website responded
normally. The PKI unit suite passed all 46 tests.

All four updated environments pass `pip check`. Full-project lint and format
checks pass. The regular Dockerfile also builds successfully from the pinned
base with the new pip lock; Docker still emits its existing advisory about the
intentional `linux/amd64` platform pin. The live deployments retain these
CA-only image IDs:

```text
corpsec-pki:local        sha256:7bf50a3c31dbda04744b1af1709b08a0cdde81dc7756c7b0c483242e830aa9b2
corpsec-pki-public:ca-20261021 sha256:42e00eec95996c4c4eb455b5cf11e3f281bfe1f346cc8c7abdefea3181c2271d
```

Future normal image builds pin pip in `build-requirements.lock` and run
`scripts/check_ca_trust.py`; the build fails if affected trust anchors remain.
The static test server is now reproducible through
`docker-compose.public-test.yml`:

```bash
docker compose -p corpsec-pki-public -f docker-compose.public-test.yml build
docker compose -p corpsec-pki-public -f docker-compose.public-test.yml up -d --no-build
```

The public test service is deliberately limited to the read-only publication
mount; it does not need write access to the container filesystem.

The previous application and public base images remain tagged
`corpsec-pki:before-pip-ca-20261021` and
`corpsec-pki-public:before-pip-ca-20261021`. They retain pip's old CA bundle;
do not redeploy them without applying the trust patch. Existing organization
Root/Issuing CA certificates are unrelated to the compromised public roots.

## Application Review

Reviewed: 2026-09-08. Scope: application source, templates, state/publication handling, Docker defaults, dependency packaging, and documentation.

The core controls are sound: private keys and passphrases are not intentionally persisted; sensitive responses are no-store; authentication, CSRF protection, TLS guards, restrictive browser headers, non-root/read-only Docker defaults, state checksums, and publication checks are present.

## Resolved findings

1. Maintenance imports and reset now acquire the state operation lock.
2. Maintenance uploads now use a raw `application/zip` request body with a CSRF header, avoiding multipart upload-file spooling.
3. Full maintenance bundles now include an HMAC-SHA-256 manifest authenticated by `CORPSEC_MAINTENANCE_BUNDLE_SECRET`.
4. ZIP parsing rejects symbolic links and duplicate entries. Public imports allow only the expected layout and require `SHA256SUMS` to cover every public file exactly once.
5. `.gitignore` and `.dockerignore` now exclude `test-runtime/` and `docker-compose.test-lan.yml`.
6. Maintenance rollback data now stays inside the configured writable mounts, and full imports rebuild from an empty publication tree so stale files cannot survive restoration.
7. All request bodies are bounded while streaming; maintenance uploads use the 16 MiB limit, cap expanded size and entry count, and reject encrypted ZIP entries.
8. Docker build context exclusions now cover production environment, state, and publication paths; the image packages the MIT license explicitly.
9. Public and full bundle exports now require POST plus a session CSRF token; public export is not exposed as a state-changing GET request.
10. Production now disables initial setup and local reset by default; non-loopback configurations require an explicit trusted-host allow-list.
11. State loads and saves reparse certificate and CRL encodings, verify signatures and metadata, and preserve recorded revocations in the current CRL.
12. Public bundle imports verify CA certificate/CRL signatures, DER/PEM consistency, chain order, and local Root/Issuing fingerprints when local state exists.
13. Full maintenance imports reject stale or same-revision divergent state, even when the bundle HMAC is valid.
14. Docker health checks follow `CORPSEC_PORT` and send an allowed Host header; the release gate checks actual Docker health under the production profile.
15. Production requires configured administrator authentication and rejects wildcard trusted hosts.
16. State continuity records bind new revisions to the prior authoritative checkpoint; initialized imports reject divergent higher-revision forks.
17. Public publication comparisons include the authoritative revision, current CRLs, certificate set, and status data; old publication bundles cannot remove a recorded revocation.
18. Empty production recovery requires an independently retained Root fingerprint and state checkpoint.
19. Persisted certificate subject, validity, key-usage, CA-profile, URL, AKI, CRL, exact revocation metadata, and state object shapes are revalidated on every load.
20. Full maintenance imports now provide a non-mutating preview and reject a changed upload between preview and confirmation.
21. The dashboard now detects missing, malformed, and out-of-order audit revisions, and independent checkpoints retain an audit digest and count.

## Residual risk

The application cannot guarantee memory erasure across Python, browser, operating-system, or virtualization layers. A compromised administrator endpoint, host, hypervisor, or dependency can read a private key while it is in use. Root-key custody must remain offline and operational controls must prevent snapshots, swap/hibernation retention, and unintended browser or password-manager synchronization.

Remaining implementation work includes multiple issuing-CA generations and rollover, explicit
officer authorization and handover records, CSR/proof-of-possession issuance, publication delivery
and independent verification tracking, browser-level secret persistence testing, complete artifact
history/layer scanning, and crash/concurrency recovery rehearsal.
