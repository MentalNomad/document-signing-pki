# Document Signing PKI · Administrator walkthrough

[README](../README.md) · [Issue](#issue-two-credentials) · [Renew](#replace-a-credential) · [Revoke](#revoke-the-original) · [Publish](#publish-and-verify) · [Recover](#back-up-and-preview-recovery)

Example Workshop needs two people to sign documents. We’ll issue both credentials, replace one, and retire the original. The public directory will then show **three signer certificates for two people**. Follow the serial numbers to see which credential is still valid.

These are real browser captures of a disposable test PKI. Dark blocks cover one-time secrets. The hostnames are examples, not live services. For installation and operational safeguards, start with [deployment](deployment.md) and [security](../SECURITY.md).

## Sign in and initialize

Check the purple **TEST MODE** banner and confirm the state and publication directories are separate from any live store. Use only disposable credentials for rehearsal. Sign in with the administrator account; its password is not a CA passphrase.

![Administrator sign-in form with empty fields and the test banner](screenshots/01-sign-in.png)

On an empty store, select **Initial Setup**. Check the exact organization and both CA names. Enter the primary hostname without a scheme or path. Leave **Backup publication host** blank for a single host, as shown below. If the primary is not highly available, we recommend mirroring to a second independent host. Choose before setup: editing the public page later cannot change URLs in issued certificates.

![Example Workshop setup with only the primary hostname entered](screenshots/02-initial-setup.png)

The remaining certificate examples use two hosts: `pki.example.test` and `backup-pki.example.test`. With one host, each publication link appears only once.

Prepare secure storage before selecting **Create PKI**. Use distinct passphrases. Copy both encrypted keys, verify that each is saved under the right name, then acknowledge custody and continue. The app cannot show them again. Keep the Root key offline. Only the Issuing CA key is needed for routine signer work.

![Separate Root and Issuing CA copy controls with both key fields masked](screenshots/03-ca-key-result.png)

## Issue two credentials

In a private browser window, choose **Issue**. Enter the signer’s name, official email, title, display role and validity. The organization comes from setup. Supply the encrypted Issuing CA key and its passphrase, then set a new passphrase for the signer key. For Windows or LibreOffice, select **Create an encrypted PKCS#12/PFX** and supply a separate password.

![Records Officer form with the optional PKCS#12 password field expanded](screenshots/07-issue.png)

Choose **Issue certificate**. Record the serial and fingerprint. Save the encrypted signer key and, if requested, click **Download encrypted PKCS#12** before leaving. Transfer the credential securely and communicate its password separately. Never send a CA key to a signer. See [LibreOffice signing](libreoffice-signing.md).

![One-time signer output for serial 2000 with masked key and PKCS#12 download](screenshots/08-issue-result.png)

Repeat for Demo Signer B, Document Reviewer. In this run A received `2000` and B received `2001`. If the response is lost, check the inventory before retrying: a certificate may already exist. Follow the [lost credential procedure](../SECURITY.md).

## Replace a credential

Open **Renew**, find Demo Signer A by serial `2000`, and select **Renew** on that row. You can also start from **Certificates**.

![Renew page listing signer credentials and their renewal actions](screenshots/09-renew-select.png)

Review the prefilled details. Leave advanced key reuse off, authorize with the Issuing CA, and choose **Create replacement credential**. Save the new key using the same custody procedure.

![Replacement form warning that the previous certificate stays active](screenshots/10-renew-form.png)

![Replacement serial 2002 with the new private key hidden](screenshots/11-renew-result.png)

The replacement has serial `2002`. **Renewal does not revoke the old certificate.** The next screen shows both A credentials still valid alongside B.

## Revoke the original

Open **Revoke**. Match the serial, not just the name. Select only `2000`, choose **Cessation of operation** for this rehearsal, then **Review revocation**.

For an actual **Key compromise**, review all affected serials. The list expands to every unrevoked signer certificate sharing the selected keys. If another renewal changes the list before confirmation, review it again. A legacy **compromised key** warning means that serial still needs attention: it has not been revoked. Do not use the key again.

![Original serial 2000 selected while 2001 and 2002 remain unchecked](screenshots/12-revoke-select.png)

Check the name, role, serial and reason again. Authorize with the Issuing CA, check the confirmation box and choose **Revoke and generate local CRL**. This records a persistent revocation and signs a local certificate revocation list (CRL). Save the expected CRL SHA-256 fingerprint for independent verification.

> The screenshots below show the earlier interface. Buttons and results that say “publish” or “published” refer only to local generation. No public host was contacted.

![Revocation confirmation for the original Records Officer credential](screenshots/13-revoke-confirm.png)

![Revocation completed with Issuing CA CRL 2001](screenshots/14-revoke-result.png)

## Refresh the revocation list

On **CRLs**, check the issuer, latest number, **Signature verified locally** and **Next update**. The Issuing CA list advanced from `2000` to `2001` on revocation. CRL numbers and certificate serials are separate sequences.

![Verified Issuing CA and Root lists above the refresh form](screenshots/15-crls.png)

Refresh before expiry even when no other signer has been revoked. Supply the Issuing CA key and passphrase and select **Generate local CRL**. This produced `2002`, retaining the revocation. Use the new fingerprint for this release. [Root CRL maintenance](../README.md#revocation) is offline only.

![Refresh confirmation showing the next Issuing CA CRL number 2002](screenshots/16-crl-refresh-result.png)

## Check the result

The **Dashboard** counts the two CAs as well as the signers. Four valid certificates and one revoked certificate are expected here. Review recent audit events for the operations you performed.

![Dashboard showing four valid certificates, one revoked and the audit history](screenshots/04-dashboard.png)

On **Certificates**, filter by name or status. The original A credential is revoked; B and the replacement A remain valid. Scroll horizontally for identifiers on narrower screens.

![Inventory with a revoked original and two valid signer credentials](screenshots/05-certificates.png)

Choose **Inspect** on `2002`. Compare the fingerprint, issuer and validity. Authority Information Access identifies where to fetch the issuer; CRL Distribution Points identify where to check revocation.

![Replacement certificate chain, key usage and both publication locations](screenshots/06-certificate-details.png)

## Publish and verify

**Publication** compares local files with administrative state. If a local build failed after revocation, keep the saved state, resolve the error and select **Rebuild local files from state**. Do not revoke again. **Local files current** does not establish remote delivery. Each configured host shows **Unknown** delivery and **Unverified** status because the app does not contact it.

The **Expected CRLs from local state** table gives the number, next update and SHA-256 fingerprint of each signed CRL, even if the local public directory is out of date.

![Earlier publication view with the local files and state both at revision 6](screenshots/17-publication.png)

Use **Maintenance → Download public bundle**. After authorized publication at each web root, independently retrieve the served files from each host. Compare the checksums and CRL fingerprint with the intended release, not just with another mirror. Check the CRL signature, validity, number and revoked serials. Record each host's result separately.

**The next screenshot is not part of the administration app.** It shows what recipients see when they open your public PKI URL after you publish the files. This example has two hosts. The current footer lists configured hosts without claiming the mirrors match.

Recipients can download the Root CA certificate from this page, verify its SHA-256 fingerprint through an independent channel, then import it into Adobe Acrobat and [trust it for document signatures](https://helpx.adobe.com/acrobat/desktop/e-sign-documents/manage-digital-signatures/set-certificate-trust.html). Opening the publication URL alone does not establish trust.

The certificates and revocation lists use standard X.509 formats. When validating a signature, viewers such as Acrobat can automatically retrieve missing issuer certificates and revocation lists using the [URLs embedded in the certificates](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.13), subject to viewer settings and network access. They do not scan the website or require a particular folder layout.

![Public Example Workshop index with CA downloads, signer status and CRLs](screenshots/18-public-validation.png)

With a single host, the footer lists just that host. In either case, recipients must independently verify the Root fingerprint and decide whether to trust it. The directory alone does not validate a PDF.

![Single-host public index ending with Published at pki.example.test](screenshots/18b-public-single-host.png)

## Back up and preview recovery

The **public bundle** contains the certificates, current CRLs, policy, index and verification files that recipients need. It cannot restore the administrative store. The **full maintenance bundle** adds information that is not public:

- **Administrative state** (`state.json`): CA settings, certificate records, next serial and CRL numbers, revocations, historical CRLs and revision history. This lets a replacement administrator continue where the previous one stopped.
- **Audit events** (`audit.jsonl`, when present): who performed each recorded operation, when, its outcome and the associated revision.
- **Authenticated maintenance manifest** (`manifest.json`): PKI identity, schema version, revision, state digest and integrity information used to verify the archive. The public manifest describes the publication instead.

After each maintenance session, also download the **full maintenance bundle** privately and retain the **independent checkpoint** separately. Protect the bundle authentication secret outside the archive. None of these replaces the separately secured CA keys and passphrases.

![Maintenance controls for public files, private recovery and the independent checkpoint](screenshots/19-maintenance.png)

Under **Import Full Maintenance Status Bundle**, choose the private ZIP, acknowledge replacement and select **Import maintenance bundle** to preview. Compare the PKI identity and revision with the independent checkpoint. Here revision 6 contains five certificates, four CRLs and one revocation.

![Eligible archive preview before the separate Confirm maintenance import action](screenshots/20-maintenance-preview.png)

Stop at **Confirm maintenance import** for this demo. No import or reset was performed. Rehearse restoration only on another disposable store. Read the [recovery prerequisites](../README.md#maintenance-bundles) and [disaster recovery guide](disaster-recovery.md) first.

If you see **Import recovery required**, stop. Preserve both directories, including hidden backup entries, and follow the [rollout and rollback guide](rollout-rollback.md). Do not reset or retry.

## Test and troubleshoot

**Test PKI** describes a CLI demo for additional expiry states. It discards the CA keys, so start with browser setup if you need to authorize later operations.

![Disposable test guidance and demo command](screenshots/21-test-pki.png)

**Documentation** lists the operational references. Check [the threat model](../THREAT_MODEL.md) before planning a live deployment.

![Built-in documentation listing and recipient trust warning](screenshots/22-documentation.png)

Reopening Initial Setup on this initialized store produced the rejection below. Return to the dashboard and check the existing PKI identity. Do not reset the store to dismiss this message.

![Setup rejected because the store is already initialized](screenshots/23-request-rejected.png)
