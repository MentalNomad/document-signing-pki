# Threat model

## Security objective

The service administers a private document-signing PKI without retaining any CA or signer private key. The primary objective is to prevent secret persistence while maintaining correct, auditable certificate issuance and revocation state.

## Assets

- Root, Issuing CA, and signer private keys and their passphrases.
- Serial and CRL-number allocation state.
- Revocation records and current CRLs.
- Administrator authentication state.
- The integrity and availability of public certificates, CRLs, fingerprints, and publication metadata.
- The accuracy of the non-secret audit trail.

## Trust boundaries

```text
Administrator browser
        | HTTPS or loopback HTTP
        v
Reverse proxy (optional) -> FastAPI process -> checksummed JSON state
                                  |
                                  +----------> public PKI directory
                                  |
                                  +----------> OpenSSL verifier (public inputs only)
```

The administrator workstation, operating system, browser, server kernel, Python runtime, `cryptography`, and OpenSSL are trusted computing base components. The public directory and all configured publication hosts are untrusted for confidentiality but must be integrity-checkable. Recipients and their PDF validators are outside the administrative trust boundary.

## In-scope attackers and failures

- A remote unauthenticated user who can reach the service because of a deployment mistake.
- An authenticated administrator making a dangerous or mistaken request.
- Cross-site request forgery and malicious framing.
- Browser caching, form completion, history, or client storage retaining secrets.
- Application logging, exception reporting, temporary files, Docker layers, or persistence code leaking request bodies or key material.
- Wrong, malformed, encrypted, or mismatched CA keys.
- Concurrent requests allocating the same serial or CRL number.
- Path traversal or a misconfigured publication/state path.
- Partial writes, restart during a mutation, malformed certificates, expired certificates, or stale CRLs.
- Modification of public artifacts after generation.
- A test-mode operation accidentally targeting production paths.

## Out of scope and residual risks

- A compromised administrator endpoint, browser extension, kernel, hypervisor, server process, or Python/crypto dependency can read keys while they are legitimately in RAM.
- Swap, hibernation, core dumps, hypervisor snapshots, and forensic acquisition can retain RAM. Deployment hardening must disable or encrypt these mechanisms where appropriate.
- Best-effort overwriting cannot prove that garbage-collected or native-library copies have been erased.
- A private CA is not automatically trusted by recipients and does not by itself establish intent, legal authority, notarization, or non-repudiation.
- This service is not an HSM and does not protect a key from an attacker present during use. HSM/PKCS#11 integration would be a separate architecture.

## Controls

| Threat | Control |
|---|---|
| Key persistence | In-memory-only key APIs; no body logging; mutable-buffer clearing; secret-canary tests; excluded server-side downloads |
| Browser retention | Private-window warning; no-store; no service worker/storage; autocomplete off; page-hide clearing; explicit downloads only |
| Network interception | Loopback default; non-loopback startup guard; TLS declaration and authentication required for LAN use |
| Unauthorized actions | Administrator authentication, short signed sessions, SameSite/HttpOnly cookies, CSRF tokens, confirmation screens |
| Web injection | Server-side escaping, restrictive CSP, no external assets, strict input validation, no secrets in URLs |
| Wrong CA key | Public-key comparison against the Issuing CA certificate before any mutation |
| Duplicate serial/CRL number | Exclusive process lock, monotonic counters, and uniqueness validation before atomic snapshot replacement |
| State corruption or partial write | Canonical JSON checksum, schema validation, same-filesystem temporary snapshot, file and directory `fsync`, atomic replacement |
| State/publication drift | JSON snapshot is authoritative; publication is a deterministic rebuild with atomic public writes, checksums, and a revision marker |
| Tampered maintenance backup | Full maintenance bundles carry an HMAC-SHA-256 verified with a separately stored maintenance-bundle secret |
| Directory escape | Resolved absolute roots, safe generated filenames, no user-controlled output path segments |
| Test/production collision | Explicit test-mode flag, separate resolved roots, path non-overlap guard, persistent TEST MODE banner |
| Silent cryptographic regression | Certificate-profile assertions and independent OpenSSL verification after major operations |
| Audit secret leakage | Structured allow-list audit events; identifiers/results only; no request bodies or exception locals |

## Security invariants

1. No private key or passphrase crosses into JSON/text state, public files, application logs, exception text, environment configuration, subprocess arguments, or server temporary files.
2. Only public artifacts and non-secret metadata survive a request.
3. Every issued certificate uses a unique serial from the correct Issuing CA namespace.
4. Revocation status comes from authoritative state and is reflected in a newly signed, verified CRL before success is reported.
5. A CA private key must match its configured certificate before use.
6. Root and Issuing CA certificates cannot be revoked through the signer workflow.
7. Test mode cannot resolve to either configured production storage root.

## Security review gates

- Run the secret-canary suite before every release.
- Review changes touching request logging, exception handling, serialization, downloads, persistence, subprocesses, or Docker build context.
- Verify generated profiles and CRLs with both `cryptography` and OpenSSL.
- Test backup restoration and deterministic publication rebuild before production issuance.
- Treat a secret-persistence test failure as a release blocker and rotate any real key that may have been exposed.
