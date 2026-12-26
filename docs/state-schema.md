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
- `revocations`: effective UTC date, standard reason, first local CRL number containing the revocation, and certificate ID;
- `next_ids`: monotonically increasing internal identifiers;
- `publication_revision`: last state revision successfully written to the local public tree, not evidence of delivery;
- `continuity`: optional compatibility envelope containing the stable Root CA `pki_id` and a
  strictly increasing list of `{revision, semantic_sha256}` checkpoints. New saves retain the
  previous checkpoint and append the next authoritative state revision. `semantic_sha256` excludes
  the snapshot checksum, publication revision, and continuity envelope itself.

Certificate entries include role, signer role, subject fields, issuer fingerprint, serial, SHA-256 fingerprint, SKI/AKI, UTC validity, filename stem, optional superseded-certificate ID, creation time, and base64 DER. Unique fingerprint, filename, and `(issuer fingerprint, serial)` constraints are validated whenever the snapshot is loaded or saved.

## Atomic mutation

Each mutation:

1. acquires an exclusive lock on `.operation.lock`;
2. loads, checksums, parses, and cryptographically validates the complete snapshot;
3. validates supplied key material and generates all new public cryptographic objects in memory;
4. clones and mutates the state in memory, including counter allocation;
5. validates uniqueness and referential invariants;
6. canonicalizes and checksums the complete next snapshot;
7. writes a uniquely named temporary snapshot in the state directory with mode `0600`;
8. flushes the file, atomically replaces `state.json`, and flushes the directory;
9. appends and flushes an allow-listed event to `audit.jsonl`;
10. rebuilds local public files and records their revision after a successful build.

The same-filesystem atomic rename means readers observe either the old complete snapshot or the new complete snapshot, not a partial document. A public-rebuild failure does not erase a newly generated one-time private key response; it is reported prominently and can be corrected by rebuilding from state.

## Derived status and queries

The inventory is intentionally small, so filtering and sorting occur in memory. `revoked` takes precedence. If another signer certificate with the same DER-encoded public key (SubjectPublicKeyInfo) has a `keyCompromise` entry, an unrevoked sibling has the derived status `compromised key`, not a newly recorded revocation. Otherwise status is `expired`, `expiring soon`, or `valid` from UTC validity bounds. Malformed records are rejected during validation or shown as `malformed/unknown`.

Compromise is derived from existing signer certificates and revocations. No key registry, new state field or startup migration is required. The service's `publication_status()` returns `current` as a compatibility alias of `local_current`. The separate `remote_hosts` list describes configured destinations only; delivery and verification evidence is not stored.

## Audit file

Each `audit.jsonl` line is a canonical JSON object containing only UTC timestamp, operation, actor/session identifier, certificate serial/fingerprint when applicable, result, state revision, and a small allow-listed details object. Arbitrary request data, private keys, passphrases, exception locals, and sensitive form values are prohibited.

An audit append cannot be made atomically with the snapshot replacement. The snapshot therefore
remains the operational authority. The audit log is informational; the dashboard reports missing,
malformed, or out-of-order revision events as warnings. This is preferable to making the audit log
another mutable authority.

## Backup and recovery

Use Maintenance → Export Full Maintenance Status Bundle after every completed maintenance session. The bundle contains `state.json`, optional `audit.jsonl`, and an HMAC-authenticated manifest; store it privately. Verifying and importing this full bundle requires the separately stored `CORPSEC_MAINTENANCE_BUNDLE_SECRET`. Export a public publication bundle separately when moving public files.

If the public directory is lost, rebuild it deterministically from `state.json`. Full-state imports reject stale or divergent revisions and recheck certificate, CRL, metadata, and revocation continuity. If `state.json` is lost, do not resume issuance from public files: the app has no public-files-to-state import workflow. OpenSSL-compatible exports are derived recovery aids, not live state.

An initialized host accepts a higher-revision maintenance bundle only when its current checkpoint
appears in the incoming continuity history. This rejects a valid HMAC-authenticated fork that was
created from an earlier snapshot. An empty production recovery host must be configured with the
independently retained `CORPSEC_RECOVERY_PKI_ID` and `CORPSEC_RECOVERY_CHECKPOINT` values before
import. The web workflow previews the bundle's identity and counts before confirmation and binds
the final import to the previewed bundle SHA-256 digest. The independent checkpoint also records
the audit byte digest and event count. The dashboard reports missing, malformed, or out-of-order
audit revisions as warnings; audit history does not override authoritative state.
