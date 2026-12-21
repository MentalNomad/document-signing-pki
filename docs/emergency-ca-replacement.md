# Emergency CA replacement

Root and Document Signing CA replacement is deliberately excluded from the normal web revocation workflow. It is a separately authorized, offline operation because it requires the Root private key and changes the trust hierarchy.

## Trigger and authorization

Use this procedure only for confirmed or suspected CA-key compromise, an unusable CA key, an invalid CA certificate, or an approved planned rollover. Record the incident or change authorization, affected certificate fingerprints, effective time, approvers, custodians, and communication plan without recording private material.

## Issuing CA replacement

1. Isolate the online administration server. Preserve a verified backup of `state.json`, `audit.jsonl`, the generated OpenSSL export, and the entire public tree.
2. On a dedicated offline workstation, independently verify the Root certificate fingerprint against the organization’s out-of-band record.
3. Generate a new encrypted Issuing CA key and CSR offline using the established application certificate profile. Never copy the Root key to the online service.
4. Sign the replacement Issuing CA certificate with the offline Root key. Independently inspect its Basic Constraints, path length, Key Usage, AIA, CRL Distribution Points, policy extension, algorithms, serial, validity, Subject Key Identifier, and Authority Key Identifier.
5. If the old Issuing CA certificate must be revoked, add it to the Root CA’s offline revocation records, generate and cryptographically verify a new Root CRL, and increment the Root CRL number. The current application does not automate this emergency state transition.
6. Create a fresh application state store for the replacement hierarchy or use a separately reviewed migration tool. Never edit a checksummed `state.json` by hand. Retain the old public certificates, CRLs, audit data, and signed-document validation records as a read-only historical PKI.
7. Reissue every still-authorized signer with a new keypair under the replacement Issuing CA. Do not reuse keys after a CA compromise unless a written risk decision explicitly permits it.
8. Publish the replacement chain, both current CRLs, signer certificates, status metadata, fingerprints, and checksums identically to each configured publication host.
9. Verify the new hierarchy and both CRLs independently with OpenSSL, then perform the LibreOffice/PDF acceptance test documented in `docs/libreoffice-signing.md`.
10. Notify relying parties of the old and new Root/Issuing fingerprints, revocation effective time, and any required trust-store changes through an authenticated out-of-band channel.

## Root CA replacement

A compromised or unusable Root is a new trust anchor, not an ordinary renewal. Establish a new Root and Issuing CA during an offline ceremony, obtain the required governance approval, distribute the new Root fingerprint out of band, reissue all signers, and keep the old hierarchy available only for historical validation and incident evidence. A compromised Root cannot make its own replacement trustworthy.

## Release boundary

Do not improvise this operation in the production web UI. Before using a migration utility, require source review, a dummy-PKI rehearsal, before/after state and publication backups, independent OpenSSL validation, secret-persistence scans, and two-person custody of the Root key.
