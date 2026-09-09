# Security review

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
