# Backup and disaster recovery

If an import or rollback was interrupted, **preserve both directories, including hidden backup entries**. Follow the [interrupted import procedure](rollout-rollback.md#interrupted-import-preserve-the-evidence) before any retry or restore.

## What to back up

After every issuance, renewal, revocation, or CRL refresh, export and privately store a full maintenance status bundle. It contains:

- `state.json` — authoritative checksummed CA state;
- `audit.jsonl` when present — append-only non-secret audit history;
- `manifest.json` — metadata and an HMAC authenticated with `CORPSEC_MAINTENANCE_BUNDLE_SECRET`.

Also download the independent state checkpoint. Keep it separately from the bundle; it records the
Root fingerprint, state revision, and semantic state digest used to detect a divergent restore.

Also retain a public publication bundle or a verified copy of the deployed public tree. `state/openssl-export/` is a derived local view and is rebuilt from state; it is not included in the maintenance bundle.

Back up separately:

- deployment configuration excluding secrets that are maintained in the approved secret-management system.

These files contain public objects and private-but-non-secret administrative metadata. They contain no CA or signer private key. Back them up with normal organizational confidentiality and integrity controls.

Private keys have separate offline custody. Maintain at least two encrypted Root backups in separate secure locations, an encrypted Issuing CA recovery copy, and approved signer recovery material when policy permits it. Keep passwords through the organization's approved offline recovery process, not beside key files.

## Restore

1. Build a clean, isolated Debian host from a reviewed image.
2. Configure the same `CORPSEC_MAINTENANCE_BUNDLE_SECRET` used to export the bundle and, for production recovery, set `CORPSEC_RECOVERY_PKI_ID` and `CORPSEC_RECOVERY_CHECKPOINT` from the separately retained checkpoint. Start the app on loopback with empty, correctly permissioned state and public directories.
3. Use Maintenance → Import Full Maintenance Status Bundle, review its preview, and explicitly replace the empty store.
4. Run `document-signing-pki verify-store`; stop if its checksum or invariants fail.
5. Compare `status/revision.txt` with the restored state revision and verify `SHA256SUMS`.
6. Validate Root, Issuing CA, signer chains, and both current CRLs independently with OpenSSL.
7. Start on loopback and inspect inventory, revocations, audit history, and publication status.
8. Perform a dummy operation in a separate test-mode store; never modify restored production state for a recovery drill.

Routine Root CRL refresh occurs only on the disconnected Root CA system with `document-signing-pki refresh-root-crl --offline`. The Root key is read from standard input and its passphrase is entered interactively; neither is accepted as a command argument or environment value.

If only public files survive, do not resume issuance. Certificates and CRLs can reconstruct much of the inventory, but not exact counters, historical CRLs, revocation metadata, supersession relationships, or audit history. There is no public-files-to-state import workflow.

## Annual exercise

At least annually, restore copies in an isolated environment, verify passphrase recovery, inspect permissions, rebuild publication, create a separate dummy certificate/CRL, and destroy the temporary exercise environment according to policy. Never use the production Root key for a casual test.

## Compromise recovery

A lost or exposed signer key requires immediate revocation and replacement. An exposed Issuing CA key requires the approved offline emergency procedure: stop issuance, protect evidence, use the offline Root to revoke/replace the Issuing CA, publish the Root CRL and new chain, reissue signer credentials, and notify relying parties. Root compromise requires a new PKI and explicit trust-anchor transition.
