# Backup and disaster recovery

## What to back up

After every issuance, renewal, revocation, or CRL refresh, back up together:

- `state/state.json` — authoritative checksummed CA state;
- `state/audit.jsonl` — append-only non-secret audit history;
- `state/openssl-export/` — generated recovery aids;
- the complete `pki-public/` directory;
- deployment configuration excluding secrets that are maintained in the approved secret-management system.

These files contain public objects and private-but-non-secret administrative metadata. They contain no CA or signer private key. Back them up with normal organizational confidentiality and integrity controls.

Private keys have separate offline custody. Maintain at least two encrypted Root backups in separate secure locations, an encrypted Issuing CA recovery copy, and approved signer recovery material when policy permits it. Keep passwords through the organization's approved offline recovery process, not beside key files.

## Restore

1. Build a clean, isolated Debian host from a reviewed image.
2. Restore `state.json` and `audit.jsonl` with owner-only permissions.
3. Run `corpsec-pki verify-store`; stop if its checksum or invariants fail.
4. Restore or rebuild the public directory with `corpsec-pki rebuild-publication`.
5. Compare `status/revision.txt` with the state revision and verify `SHA256SUMS`.
6. Validate Root, Issuing CA, signer chains, and both current CRLs independently with OpenSSL.
7. Confirm next serial and CRL numbers in `state/openssl-export/` are greater than every previously issued value.
8. Start on loopback and inspect inventory, revocations, audit history, and publication status.
9. Perform a dummy operation in a separate test-mode store; never modify restored production state for a recovery drill.

Routine Root CRL refresh occurs only on the disconnected Root CA system with `corpsec-pki refresh-root-crl --offline`. The Root key is read from standard input and its passphrase is entered interactively; neither is accepted as a command argument or environment value.

If only public files survive, do not resume issuance automatically. Certificates and CRLs can reconstruct much of the inventory, but the exact next counters and audit history require administrator review and an explicit recovery/import procedure.

## Annual exercise

At least annually, restore copies in an isolated environment, verify passphrase recovery, inspect permissions, rebuild publication, create a separate dummy certificate/CRL, and destroy the temporary exercise environment according to policy. Never use the production Root key for a casual test.

## Compromise recovery

A lost or exposed signer key requires immediate revocation and replacement. An exposed Issuing CA key requires the approved offline emergency procedure: stop issuance, protect evidence, use the offline Root to revoke/replace the Issuing CA, publish the Root CRL and new chain, reissue signer credentials, and notify relying parties. Root compromise requires a new PKI and explicit trust-anchor transition.
