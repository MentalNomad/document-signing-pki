# Persistent state schema

SQLite is private-but-non-secret and authoritative. Certificate and CRL bytes are public cryptographic objects and may be duplicated in SQLite and the publication tree. No key, passphrase, CSR containing secret data, request body, or PKCS#12 byte is stored.

## Tables

### `schema_migrations`

`version INTEGER PRIMARY KEY`, `applied_at TEXT NOT NULL`.

### `store_config`

One row containing organization DN values, primary and backup publication hosts, current schema/profile version, initialization time, and test-mode flag. Hostnames are immutable after first issuance unless the operator performs an explicit migration/reissue plan because URLs are embedded in certificates.

### `ca_state`

One row for each CA certificate: `ca_id`, certificate fingerprint, role, next serial, next CRL number, CRL validity days, and last-CRL timestamps. `next_serial` starts at hexadecimal `2000` for signer issuance, matching the manual. Allocation occurs inside `BEGIN IMMEDIATE`.

### `certificates`

Stores certificate DER, generated public filenames, role, subject fields, issuer fingerprint, serial, fingerprints/key identifiers, validity, creation time, and supersession relationship. A unique `(issuer_fingerprint, serial_hex)` constraint prevents duplicate issuance. DER is the source for parsed display fields; selected fields are indexed for filtering.

### `revocations`

One row per revoked certificate with certificate ID, effective UTC time, standard reason, audit operation ID, and the CRL number that first published the revocation. Presence in this table—not file presence—is authoritative.

### `crls`

Stores issuer fingerprint, CRL number, this/next-update times, DER bytes, publication filename, creation time, and a verification result. Historical CRLs remain available for audit/recovery; the highest verified CRL number is current.

### `audit_events`

Append-only allow-listed event data: UTC timestamp, operation, actor/session identifier, certificate serial/fingerprint when applicable, result code, and a small JSON object restricted to non-secret fields. It never accepts arbitrary request data.

## Derived status

`revoked` overrides time-based status. Otherwise status is `expired`, `expiring soon`, or `valid` from UTC validity bounds and a configurable warning interval. Parse or chain failures are presented as `malformed/unknown` and never silently classified as valid.

## Backup and recovery

Back up the SQLite database, configuration, and public directory together after each successful mutation. The database is the authority for serial allocation and revocation. If the public directory is lost, it is rebuilt from SQLite. If SQLite is lost, public certificates and CRLs can reconstruct much of the inventory, but exact next-number and audit history cannot be guaranteed; production issuance must remain disabled until an administrator reviews and advances recovered counters.

OpenSSL-compatible `index.txt`, `serial`, and `crlnumber` snapshots are generated from the database for inspection and recovery. They are exports, not writable authorities.

