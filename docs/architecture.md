# Architecture and PKI compatibility

## Required hierarchy and certificate profiles

The application implements this hierarchy:

```text
Offline organization Root CA
    |
    +-- Document Signing Issuing CA
            |
            +-- Secretary, President, Treasurer, and other signer certificates
```

| Profile | Key/signature | Validity default | Critical constraints and uses |
|---|---|---:|---|
| Root CA | RSA 4096 / SHA-256 | 15 years | `CA:true`, `pathLen:1`; `keyCertSign`, `cRLSign` |
| Document Signing Issuing CA | RSA 4096 / SHA-256 | 7 years | `CA:true`, `pathLen:0`; `keyCertSign`, `cRLSign` |
| Document signer | RSA 3072 / SHA-256 | 2 years | `CA:false`; `digitalSignature`, `contentCommitment` (the X.509 bit historically named `nonRepudiation`); no EKU |

The Root certificate carries both Root CRL distribution points and the CPS URLs. The Issuing CA carries both Root `caIssuers` AIA URLs, both Root CRL distribution points, and the CPS URLs. Each signer carries both Issuing CA `caIssuers` URLs, both Issuing CA CRL distribution points, and the CPS URLs. The default paths and filenames are defined by `app/crypto.py` and `app/publication.py`; hostnames are required setup values with no software defaults.

The certificate/CRL bytes produced by the application are interoperable with OpenSSL, Windows certificate stores, LibreOffice, and PDF validators. The application uses `cryptography` for its operations and presents OpenSSL-compatible inspection commands; operators should perform independent OpenSSL validation before production use.

## Runtime architecture

The service is deliberately small:

- FastAPI handles server-rendered administrative pages and form posts.
- Jinja templates and a small local JavaScript file provide the UI; there are no third-party browser resources, service workers, analytics, or telemetry.
- `cryptography` performs in-memory key generation, certificate issuance, PKCS#8/PKCS#12 serialization, and CRL signing.
- A checksummed, schema-versioned `state.json` snapshot contains public certificate bytes plus private-but-non-secret CA state. It is authoritative for serial allocation and revocation status.
- A configurable public directory contains only certificates, CRLs, fingerprints, checksums, status JSON, and static public pages.
- OpenSSL-compatible inspection commands use public inputs only; the application does not invoke OpenSSL for key operations.

An exclusive process lock serializes issuance, renewal, revocation, CRL generation, maintenance imports, and reset. Each state mutation builds and validates a complete new snapshot in memory, writes it to the same filesystem, flushes it, and atomically replaces `state.json`. Public output is regenerated from that snapshot. An append-only `audit.jsonl` records allow-listed non-secret events, and OpenSSL-compatible text files are generated exports.

## Secret lifecycle

Private key and passphrase form fields arrive in an HTTPS request body, are copied only as needed into mutable byte buffers, and are parsed or generated in RAM. They are never placed in application configuration, environment variables, command arguments, logs, database rows, or publication files. Mutable input and serialized-output buffers are overwritten in `finally` blocks where practical, and Python references are released. Request bodies are bounded while streaming; maintenance ZIP uploads use raw request bodies rather than multipart parsing, avoiding upload-file spooling.

Cryptography library objects and the Python runtime may create internal immutable copies. Neither garbage collection nor a general-purpose operating system can guarantee immediate RAM erasure. The UI and documentation state this limit plainly.

Generated signer keys are returned once in a `Cache-Control: no-store` HTML response. Optional PKCS#12 bytes are embedded only in that same one-time response and converted to a download by local JavaScript after an explicit click. The application does not create a server-side download file or recovery copy.

## Initial setup and the offline Root

Initial setup is a separate, loopback-only workflow. It can run with networking disabled and all assets local. It creates the Root and Issuing CA keys in one process, issues the public certificates and initial CRLs, persists only public material and non-secret CA state, and displays both encrypted CA private keys exactly once.

Initial setup is disabled by default in production and must be enabled only for the one-time
offline ceremony, then disabled again after initialization. Local reset is disabled by default in
production. Root-key operations other than initial setup are deliberately absent from ordinary
administration. Replacing or revoking the Issuing CA is an offline emergency procedure, not the
end-entity revocation workflow.

## Authentication and network boundary

The default listener is `127.0.0.1`. Loopback access may use local-only mode. Binding to a non-loopback address is rejected unless authentication is configured and the operator declares an HTTPS external URL. TLS is expected to terminate at an organization-controlled reverse proxy; forwarded scheme information is trusted only when explicitly configured.

Authentication uses a configured administrator username and an Argon2 password hash. A signed, HttpOnly, SameSite=Strict session cookie contains no key material. State-changing operations require a per-session CSRF token. Sensitive responses add no-store caching, a restrictive CSP, frame denial, MIME-sniffing protection, a no-referrer policy, and a restrictive permissions policy.

## Design constraints and resolutions

1. **Offline Root versus web setup.** A general online web workflow would weaken Root-key custody. Setup is therefore loopback-only outside test mode, offline-capable, and should be disabled after initialization.
2. **OpenSSL text database versus application state.** Two writable authorities would be unsafe. A portable, checksummed JSON snapshot is authoritative; OpenSSL-style `index.txt`, `serial`, and `crlnumber` files are generated for inspection and disaster recovery but are not a second writable database.
3. **One-time browser display versus guaranteed erasure.** `no-store`, no persistent browser storage, DOM clearing, and private-window guidance reduce exposure but cannot guarantee removal from browser or OS memory.
4. **PKCS#12 download versus no secret files.** PKCS#12 is constructed in RAM and downloaded from the one-time response using a browser Blob only after explicit user action.
5. **High-availability publication URLs.** The two locations are redundant alternatives; validators are not guaranteed to try them in order. The application checks that generated extensions contain both but does not claim failover semantics.
6. **PDF acceptance.** The application can prove chain, signature, and revocation mechanics. It cannot make a private Root automatically trusted or determine legal/recipient acceptance.
