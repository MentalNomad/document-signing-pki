# PKI improvement plan

Three-stage plan approved following the 2026-09-05 review of commit `92847bb`. Updated 2026-09-08 after implementation follow-up. **Not ready for production cutover: resolve the remaining operational and lifecycle items below first.**

## Execution boundaries

- Recheck repository instructions and working-tree changes before development. Preserve other developers' work; use isolated synthetic PKI stores for tests.
- No production deployment, host-security change, production state import/reset, production key use, certificate revocation/reissuance, or public repository release is authorized by this document. Prepare reviewed changes and cutover instructions for operator approval.
- Preserve production trust anchors, identities, revocations, and embedded publication URLs. Never silently regenerate production PKI or hand-edit its state. Keep keys, passphrases, PFX files, production records, and personal data out of source, logs, and fixtures.
- Checkboxes mean verified implementation within their stated scope, not deployment or full-stage acceptance. No stage is complete yet.

## Review evidence and immediate corrections

Follow-up validation on 2026-09-08: **43 tests passed**, Ruff lint/format and shell syntax passed, and `scripts/release-test.sh` passed. The gate built a fresh disposable image from a complete dirty-tree source identifier, scanned native/container artifacts, exercised the production profile, and confirmed actual Docker health with Trusted Host validation. Complete layer scanning and retention of exact offline release materials remain operational tasks.

Targeted disposable-PKI reproductions found:

1. **High - a higher-revision fork erases revocations.** Resolved with Root identity, state continuity checkpoints, recovery anchors, and a regression test that rejects an incompatible higher-revision fork. Independent checkpoint retention remains an operator responsibility. See `app/service.py::import_maintenance_bundle`.
2. **High - old public bundles undo published revocation.** Resolved with authoritative revision, CRL, certificate-set, status, and content comparisons plus regression coverage. Independent host delivery/verification tracking remains open. See `app/service.py::import_public_bundle`, `_verify_public_bundle`, and `publication_status`.
3. **High - state validation remains incomplete.** Resolved for the current one-issuer schema with persisted certificate metadata, CA/profile constraints, URL/AKI checks, required CRLs, exact revocation agreement, environment identity, and malformed-shape rejection. Multi-issuer validation remains part of the rollover work. See `app/state.py::validate_state` and `validate_state_cryptography`.
4. **Medium - trusted-host configuration breaks the health check.** Resolved by an allowed-host Docker probe, production authentication requirement, wildcard rejection, and a production-profile Docker health assertion. See `Dockerfile`, `app/config.py`, and `scripts/release-test.sh`.
5. **Remaining validity gap (source review).** Resolved for current issuance with active issuer/root validity checks, profile validation, renewal-source key matching, and key-compromise reuse rejection. Role-specific policy remains open. See `app/crypto.py::issue_signer_certificate`, `app/service.py::issue_signer`.

## Stage 1 - Reconcile deployment and establish dependable maintenance

- [x] Pin the Python base image by digest and runtime dependency versions in `requirements.lock`; add source image labels/environment, CPU/memory limits, and bounded container logging.
- [x] Make the health-check port follow `CORPSEC_PORT` and pass the configured trusted Host header.
- [x] Disable setup through production environment/Compose defaults; prohibit reset in production and gate it in both UI and service. Add production/test conflict and external-URL ceremony guards.
- [x] Add configurable trusted-host middleware and restrict forwarded-proto trust to loopback-bound deployment.
- [ ] Finish release reproducibility: hash-pin dependency artifacts, pin build-isolation dependencies, retain exact images/offline materials, and record complete source identity. The dependency/build locks now contain wheel hashes, the dirty-tree digest includes staged changes, and `scripts/package-release.sh` retains exact committed source/image materials; a clean committed release and operator retention are still required.
- [x] Resolve health finding 4. Enforce safe host settings for the intended loopback/proxy profile, including wildcard policy and explicit authentication requirements. Test normal production settings, not only development/test mode.
- [ ] Reconcile the approved release with deployed source and rehearse restore under actual read-only mounts. Prepare reviewed upgrade/rollback steps. Existing production environment values can override new defaults; inspect them explicitly during approved cutover.
- [ ] Separate disposable testing from production. Confirm and address swap/hibernation, snapshots/core dumps, clipboard history, extensions, downloads, backup agents, and Bitwarden custody/synchronization policy on each relevant host. Documentation has improved; host remediation is not verified.
- [ ] Establish verified private backups after every mutation, separate maintenance-HMAC secret recovery, distinct root/issuer/officer custodians, and confidential bundle storage (HMAC is not encryption).
- [ ] Add CRL deadline reminders and responsible primary/backup custodians. `scripts/check_publication.py` is restricted to internal tests with synthetic fixtures or controlled internal test endpoints; it must not check production stores, copies, or deployed production PKI folders/URLs. Production verification needs a separately reviewed procedure/tool; delivered and independently verified artifact status remains open.

Acceptance: corrected production health checks; traceable retained release; isolated restore rehearsal; approved cutover/custody procedures; verified publication and maintenance reminders.

Previously observed CRL deadlines (UTC): issuing **2026-10-01 18:14**, root **2027-02-28 18:14**. Re-read current deadlines before maintenance. Earlier public-host checks were inconclusive because VM DNS also failed for a control domain; public availability remains unverified.

## Stage 2 - Protect continuity and support the complete CA lifecycle

- [x] Reparse certificate/CRL encodings and verify signatures, certificate fingerprint/serial/issuer links, CRL metadata, issuer counters, and inclusion of recorded revocations in the latest issuing CRL.
- [x] Reject older local-state revisions and divergent checksums at the same revision. Continuity checkpoints reject divergent higher-revision forks, and recovery anchors protect empty production restores.
- [x] Verify public CA signatures, CA DER/PEM consistency, chain order, CRL signatures, local root/issuer fingerprints, complete signer sets, and status data when initialized. Publication freshness and independent host delivery tracking remain operational work.
- [x] Resolve findings 1-3. Maintenance imports bind to the intended PKI and environment; strict metadata/profile/revocation validation and ancestry/checkpoint checks reject authentic but divergent higher-numbered bundles. Empty production recovery requires independent identity/latest-state evidence.
- [x] Add an import preview/diff. The full maintenance import preview reports identity, revision, and object counts, then binds confirmation to the exact uploaded file digest; semantic state continuity is compared separately from derived publication bookkeeping.
- [ ] Enforce one authoritative writer during offline transfer, initially with a maintenance freeze. Evolve root operations into narrowly scoped request/results instead of whole-store replacement; add recoverable transactions and power-loss/restart tests.
- [ ] Support multiple issuing-CA generations (active/retired/revoked), issuer-specific counters/paths, and persistent root revocations. The current one-issuer schema and empty root-CRL refresh remain unchanged.
- [ ] Provide an offline web ceremony for issuer renewal/rollover/revocation and root CRL refresh. Preserve old chains, CRLs, and embedded URLs for historical validation; do not overwrite incompatible CA generations at existing URLs.
- [ ] Publish complete releases atomically; correct success wording and track delivered/verified state per host. Treat failures as incomplete publication, not success with a warning.

Acceptance: stale, divergent, wrong-PKI, and rollback imports rejected; recorded revocations cannot disappear; crash/concurrency recovery preserves continuity; issuer rollover retains historical validation; publication matches authoritative state and failed delivery is visible.

## Stage 3 - Improve officer workflows and prepare a clean public release

- [x] Enforce the current one-issuer profile, including a 2048-bit RSA minimum for generated/reused signer keys and signer expiry limits. Production generation defaults remain 4096-bit CAs/3072-bit signers; exact production key-size policy is still open.
- [x] Attribute web setup, issuance/reissue, revocation, issuing-CRL refresh, and explicit publication rebuild events to the signed-in operator.
- [x] Clear one-time output textarea value, defaultValue, and text content on pagehide. Real-browser acceptance and input-secret cleanup remain pending.
- [x] Resolve validity finding 5 for the current profile; issuer/profile checks, reuse matching, and mandatory new keys after recorded key compromise are enforced. Role-specific policy remains to be formalized.
- [ ] Implement explicit officer authorization/term/approval references, credential receipt, orphaned issuance handling, and renewal overlap versus revocation decisions.
- [x] Attribute maintenance imports/exports and retain independent audit checkpoints with missing-event detection.
- [ ] Add optional CSR/proof-of-possession issuance with enforced profiles so officer keys can originate on their device/token. Document administrator access under the server-generated PFX model.
- [x] Bound all request bodies while streaming and reject unsupported maintenance-upload formats. Test secret inputs/results in real browsers without asserting guaranteed memory erasure.
- [ ] Make public signer directories opt-in; minimize personal metadata while explaining that certificate identities remain visible to recipients. Separate public validation data from private operational records.
- [ ] Prepare an allow-listed synthetic source release; scan available history, release archives, and actual image layers. Resolve author/license attribution privacy while preserving license obligations. Earlier targeted scans were not comprehensive clearance.
- [ ] Package exact recovery artifacts, schema/profile migration instructions, key/HMAC recovery, domain/hosting control, and operator runbooks; retain production state/secrets outside GitHub.
- [ ] Align documentation with tested behavior. Add regressions for all findings, production configuration, actual Docker health, crash recovery, lost responses, browser persistence, and revocation/rollover. Test PDFs with independent validators, stale/unavailable CRLs, and expired certificates; define trusted timestamping and long-term evidence retention.

Acceptance: a second operator completes synthetic issuance, handover, renewal, revocation, publication, and recovery; historical PDF scenarios pass; release passes privacy review. Production cutover and public release still require explicit approval.

## Implementation locations

Paths above are relative to `/home/sprint3015/keys` on `whisper.e`. Core files: `app/config.py`, `app/state.py`, `app/service.py`, `app/crypto.py`, `app/publication.py`, `app/main.py`, `app/security.py`, `app/static/site.js`, `app/templates/`; release/configuration: `Dockerfile`, `docker-compose.yml`, `requirements.lock`, `build-requirements.lock`, `pyproject.toml`, `scripts/release-test.sh`, `scripts/check_publication.py`, `scripts/package-release.sh`; acceptance/documentation: `tests/`, `scripts/scan_artifacts.py`, `docs/`, `SECURITY.md`, `THREAT_MODEL.md`.
