# Security review

Reviewed: 2026-09-01. Scope: application source, templates, state/publication handling, Docker defaults, and documentation.

The core controls are sound: private keys and passphrases are not intentionally persisted; sensitive responses are no-store; authentication, CSRF protection, TLS guards, restrictive browser headers, non-root/read-only Docker defaults, state checksums, and publication checks are present.

## Resolved findings

1. Maintenance imports and reset now acquire the state operation lock.
2. Maintenance uploads now use a raw `application/zip` request body with a CSRF header, avoiding multipart upload-file spooling.
3. Full maintenance bundles now include an HMAC-SHA-256 manifest authenticated by `CORPSEC_MAINTENANCE_BUNDLE_SECRET`.
4. ZIP parsing rejects symbolic links and duplicate entries. Public imports allow only the expected layout and require `SHA256SUMS` to cover every public file exactly once.
5. `.gitignore` and `.dockerignore` now exclude `test-runtime/` and `docker-compose.test-lan.yml`.
6. Maintenance rollback data now stays inside the configured writable mounts, and full imports rebuild from an empty publication tree so stale files cannot survive restoration.
7. Maintenance uploads enforce the 16 MiB limit while streaming, cap expanded size and entry count, and reject encrypted ZIP entries.
8. Docker build context exclusions now cover production environment, state, and publication paths; the image packages the MIT license explicitly.
9. Public and full bundle exports now require POST plus a session CSRF token; public export is not exposed as a state-changing GET request.

## Residual risk

The application cannot guarantee memory erasure across Python, browser, operating-system, or virtualization layers. A compromised administrator endpoint, host, hypervisor, or dependency can read a private key while it is in use. Root-key custody must remain offline and operational controls must prevent snapshots, swap/hibernation retention, and unintended browser or password-manager synchronization.
