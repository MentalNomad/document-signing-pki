# Corporate Secretary PKI Administration

Security-focused, self-hosted administration for the private X.509 document-signing hierarchy defined in the supplied Corporate Secretary PKI Manual.

The application is under active development and is **not yet approved for production keys**. Its defining invariant is that CA and signer private keys are used in RAM only and are never written to application state, publication files, logs, temporary files, container layers, or server-side downloads.

The default service binds to localhost. The finished repository will provide:

- offline-capable initial Root and Issuing CA setup;
- certificate inventory and inspection;
- signer issuance, renewal/reissue, and revocation;
- CRL generation and dual-host publication artifacts;
- one-time encrypted PKCS#8 and optional PKCS#12 output;
- a disposable test PKI and secret non-persistence tests;
- Docker Compose and Debian deployment guidance.

Design decisions and current security boundaries are documented in [THREAT_MODEL.md](THREAT_MODEL.md) and [docs/architecture.md](docs/architecture.md).

## Development status

Do not supply real private keys until the full test suite, OpenSSL interoperability checks, Docker secret scans, and deployment review have completed successfully.
