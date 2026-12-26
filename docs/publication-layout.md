# Public PKI directory

The configured public root is safe to mirror byte-for-byte to each configured publication host:

```text
pki-public/
|-- index.html
|-- SHA256SUMS
|-- fingerprints.txt
|-- ca/
|   |-- root-ca.cer
|   |-- root-ca.pem
|   |-- document-signing-ca.cer
|   |-- document-signing-ca.pem
|   `-- chain.pem
|-- certs/
|   |-- <role>-<serial>.cer
|   |-- <role>-<serial>.pem
|-- crl/
|   |-- root-ca.crl
|   `-- document-signing-ca.crl
|-- policy/
|   `-- cps.html
`-- status/
    `-- certificates.json
```

The application’s AIA/CDP filenames are stable: `ca/root-ca.cer`, `ca/document-signing-ca.cer`, `crl/root-ca.crl`, and `crl/document-signing-ca.crl`. Signer filenames contain a normalized role plus serial to avoid person names or email addresses in URL paths.

Writes are public-only; individual files are atomically replaced. `SHA256SUMS` covers every public file except itself in stable lexical order. The generated JSON and HTML distinguish valid, expiring, expired, and revoked signers. A legacy signer sharing a compromised key but missing from the CRL is labeled `compromised key`, not `revoked`. Historical signer certificates remain published because old signed documents may need them.

Private keys, passphrases, PKCS#12 files, CA database files, requests, and application logs are forbidden under this root.

Static publication hosts should serve `.cer` as `application/pkix-cert`, `.crl` as `application/pkix-crl`, and `.pem` as `application/x-pem-file` where MIME types are configurable.
