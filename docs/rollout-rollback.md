# Upgrading an existing signing PKI

This is a rehearsal and decision guide, **not authorization to touch a live PKI**.
Obtain explicit approval from the PKI owner for the precise production scope before any
access, backup, change, restart, recovery, rollback or publication. A software upgrade
does not authorize revocation, key replacement, a new CA or changes to publication URLs.
Keep existing keys and passphrases in offline custody. None is needed to upgrade or
verify the store.

The update reads the existing text state. There is no startup migration, automatic
recovery, retroactive revocation or automatic upload. Do not run initial setup, reset
the store, edit JSON or re-import a bundle as a routine upgrade step.

## Rehearse first, using synthetic data only

1. Use an isolated environment with no production mounts, configuration, secrets,
   data copies or network destinations. In the previous release, create a disposable
   PKI on loopback with `CORPSEC_TEST_MODE=true`, distinct `test-state` and
   `test-public` directories, reserved `.test` names and a new test-only
   `CORPSEC_MAINTENANCE_BUNDLE_SECRET`. Issue and renew a test signer with the same
   key; create an unrelated signer too. Retain a fixture with only one shared-key
   serial revoked for key compromise under the old behavior.
2. Export a maintenance bundle and an independent checkpoint. Close the old writer,
   record file hashes and counters, then start the candidate on **copies of those
   synthetic directories**. Verify the store with `document-signing-pki verify-store`
   using the same test settings. Compare state and audit bytes before any export or
   mutation. Check the inventory, old revocation and local publication status.
   A legacy unrevoked sibling is flagged as `compromised key`. If the old public
   JSON instead says `valid`, expect **Rebuild required**. An explicit local
   rebuild corrects the label without adding the serial to the signed CRL.
3. Exercise **Revoke** with disposable keys. Confirm the affected serials, unchanged
   prior revocations and unrelated signer, rejection of compromised-key reuse and
   successful renewal with a fresh key. Check the resulting local CRL. Keep the
   rehearsal offline; no external publication is required.
4. Restore the test bundle via **Maintenance** into a separate empty test store with
   the matching secret. Verify the preview, restored state, audit history and rebuilt
   public files. Test mode does not require the empty-production recovery anchors
   below. Run the full test suite, including [interrupted imports](../tests/test_rollback.py).
   Rehearse switching back to the retained software on unchanged synthetic state.

## Approved rollout only

1. Record both software revisions and image digests. Retain the prior tested release,
   dependency locks and configuration references. Establish one writer and suspend
   competing maintenance and replication. Confirm the expected private and public
   mounts are present, distinct and readable. Inspect **both**, including hidden
   entries, before allowing any writes. If either has `.maintenance-backup-*`, stop
   and follow the interrupted-import procedure below.
2. Secure the latest coherent private state and audit history, public tree, full
   maintenance bundle and separately held independent checkpoint. Keep the matching
   bundle authentication secret separately in approved storage. Exports can save
   state, append audit events or rebuild local files; include them in the approval
   scope. Record the Root fingerprint, revision, semantic digest, certificate serials,
   revocations, next serial and CRL counters, and current CRL numbers and validity.
   Record export order: the checkpoint's audit digest covers the log at checkpoint
   time, not audit events appended by subsequent exports.
3. Replace **only the software** during the approved window. Keep the same mounts,
   profile and configuration, with setup and reset disabled. Before enabling writes,
   verify the store and compare the recorded values, inventory, audit history and
   publication status. Stop on unexpected changes, an empty store or failed checks.
   Keep the prior build offline; never run both versions against the same mounts.
4. Review legacy `keyCompromise` entries against **all signer certificates sharing
   the public key**, including expired and renewed credentials. Names, certificate
   fingerprints and renewal links alone do not identify a shared key. Flag any still
   unrevoked siblings for explicit incident-response approval. Do not reuse the key.
   Installing the update neither changes old revocations nor issues a corrective CRL.

## Interrupted import: preserve the evidence

An **Import recovery required** warning or a hidden `.maintenance-backup-*` entry
means stop writes and publication. Do not retry, reset, rebuild, downgrade, delete or
rename remnants to bypass the guard. Do not serve or mirror the affected working tree.
After approval, preserve both trees in full, including hidden files, permissions,
audit log and partially replaced files. Never put private state into public storage.

- Public imports stage originals under the public root. Full imports stage private
  originals under the state root first, then public originals under the public root.
  If staging or returning staged entries failed, **originals may be split between
  a root and its backup**. Neither alone is necessarily a complete snapshot.
- Once staging finishes, a failed import attempts to restore each participating root
  from its backup, even if another root fails. A failed restoration retains the
  complete backups. Interrupted cleanup can also leave remnants after a successful
  import or rollback. Never assume that a leftover directory is complete, current
  or safe to publish.
- On restart, a remnant in either root blocks service mutations, including imports,
  exports and reset; a maintenance preview cannot authorize replacement. Reads or a
  successful store check alone do not clear this condition. No startup repair runs.

Have the authorized recovery operator reconcile preserved copies offline against
independent evidence. Validate a coherent candidate in separate clean directories
before any approved return to service. Keep originals intact until recovery is verified.
If the latest authoritative history cannot be established, keep issuance suspended.

## Roll back software, not PKI history

With approval, switch back to the exact prior build only if it has been shown to
accept the **current** state and no recovery is pending. Keep writes disabled if that
build lacks the needed compromise or recovery safeguards. Prefer a forward fix if
the store has advanced. Never restore an older snapshot or public tree to undo
issuance, revocations, audit events, serial allocation or CRL progression.

If state recovery is necessary, follow [disaster recovery](disaster-recovery.md).
An empty production target needs the original `CORPSEC_MAINTENANCE_BUNDLE_SECRET`
and two values from the **latest independently retained checkpoint**:
`CORPSEC_RECOVERY_PKI_ID` (Root fingerprint) and
`CORPSEC_RECOVERY_CHECKPOINT=REVISION:semantic_sha256`. An initialized store requires
the same authoritative snapshot or a descendant. A valid bundle authenticator alone
does not prove freshness. Review the preview and confirm the exact bundle only after
reconciling later activity. Public files cannot restore counters or audit history.

## Verify publication separately

Local revocation, CRL generation, a successful rebuild or a ZIP download does not
prove delivery. If rebuilding fails, preserve the newer state and withhold the local
files. After separately approved publication, independently retrieve the files from
**each configured host** using the approved operational procedure. Compare revision,
checksums and CRL fingerprints with the intended output; verify CRL signatures,
numbers, validity and affected serials. Record results per host. Treat missing or
stale evidence as unverified. The repository's publication checker is test-only.
