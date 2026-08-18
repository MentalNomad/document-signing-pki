# Portable text state

The application uses no SQL database. Its authoritative state is a small, human-inspectable, schema-versioned JSON document at `state/state.json`. At the expected rate of five or fewer certificate changes per year, rewriting and validating the whole snapshot is simpler and safer than maintaining a database.

Certificate and CRL encodings are public cryptographic objects. They may appear as base64 DER inside the private-but-non-secret state snapshot and as PEM/DER in the public tree. No private key, passphrase, request body, CSR containing secret material, or PKCS#12 byte is stored.

## Directory

```text
state/
|-- state.json
|-- audit.jsonl
|-- .operation.lock
`-- openssl-export/
    |-- index.txt
    |-- serial
    `-- crlnumber
```

`state.json` is authoritative. `audit.jsonl` is append-only. The lock and OpenSSL files contain no secrets. OpenSSL files are generated views, not writable authorities.

## Snapshot envelope

The top-level document contains:

- `schema_version`: state format version;
- `revision`: monotonically increasing mutation number;
- `checksum_sha256`: SHA-256 of canonical JSON with this field omitted;
- `store_config`: organization DN, immutable publication hosts, initialization time, profile version, and test-mode flag;
- `ca_state`: Root and Issuing CA certificate IDs, next serials, next CRL numbers, and CRL validity periods;
- `certificates`: public encodings and parsed/indexed metadata;
- `crls`: current and historical public CRL encodings and metadata;
- `revocations`: effective UTC date, standard reason, first publishing CRL number, and certificate ID;
- `next_ids`: monotonically increasing internal identifiers;
- `publication_revision`: last state revision successfully written to the public tree.

Certificate entries include role, signer role, subject fields, issuer fingerprint, serial, SHA-256 fingerprint, SKI/AKI, UTC validity, filename stem, optional superseded-certificate ID, creation time, and base64 DER. Unique fingerprint, filename, and `(issuer fingerprint, serial)` constraints are validated whenever the snapshot is loaded or saved.

## Atomic mutation

Each mutation:

1. acquires an exclusive lock on `.operation.lock`;
2. loads, checksums, parses, and validates the complete snapshot;
3. validates supplied key material and generates all new public cryptographic objects in memory;
4. clones and mutates the state in memory, including counter allocation;
5. validates uniqueness and referential invariants;
6. canonicalizes and checksums the complete next snapshot;
7. writes a uniquely named temporary snapshot in the state directory with mode `0600`;
8. flushes the file, atomically replaces `state.json`, and flushes the directory;
9. appends and flushes an allow-listed event to `audit.jsonl`;
10. deterministically rebuilds public files and records their revision on the next mutation.

The same-filesystem atomic rename means readers observe either the old complete snapshot or the new complete snapshot, not a partial document. A public-rebuild failure does not erase a newly generated one-time private key response; it is reported prominently and can be corrected by rebuilding from state.

## Derived status and queries

The inventory is intentionally small, so filtering and sorting occur in memory. `revoked` overrides time-based status. Otherwise status is `expired`, `expiring soon`, or `valid` from UTC validity bounds. Parse or chain failures are displayed as `malformed/unknown` and are never silently classified as valid.

## Audit file

Each `audit.jsonl` line is a canonical JSON object containing only UTC timestamp, operation, actor/session identifier, certificate serial/fingerprint when applicable, result, state revision, and a small allow-listed details object. Arbitrary request data, private keys, passphrases, exception locals, and sensitive form values are prohibited.

An audit append cannot be made atomically with the snapshot replacement. The snapshot therefore remains the operational authority. A startup audit check reports missing or out-of-order revision events without disabling recovery. This is preferable to making the audit log another mutable authority.

## Backup and recovery

Back up `state.json`, `audit.jsonl`, and the public directory together after every operation. These are ordinary text/public files and can be copied without database tooling. The snapshot checksum detects accidental corruption.

If the public directory is lost, rebuild it deterministically from `state.json`. If `state.json` is lost, public certificates and CRLs can reconstruct most inventory, but exact next-number and audit history cannot be guaranteed; production issuance stays disabled until an administrator reviews recovered counters. OpenSSL-compatible exports provide an additional recovery aid but are not accepted as live state without an explicit import/recovery workflow.

