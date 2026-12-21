# Codex prompt for the screenshot walkthrough

Expand the current [README.md](../README.md) in this checkout into a user guide
for Document Signing PKI. Read the README first and use it as the source for
the existing installation, deployment, security, and recovery guidance. Read
the application routes and templates as needed to verify what the current UI
actually does. Use the running test web app to capture real screenshots.

## Connect and check the test instance

Use `TEST_ADMIN_URL` supplied by the operator or identify the existing test
deployment in this workspace. Open its login page and verify the **TEST MODE**
banner. Before changing data, confirm that the test deployment uses separate
test state and publication directories and contains only synthetic identities.
Use the operator's authenticated test browser session or request the disposable
test credentials through the operator's approved channel. For a self-signed
HTTPS endpoint, verify the expected test certificate with the operator before
logging in. Keep the endpoint, local paths, and credentials out of public docs.

Capture the existing test login before entering credentials. If the existing
instance is initialized, its disposable Issuing CA key is unavailable, its
certificate cannot be verified, or its UI differs from this checkout, use a
fresh isolated test instance for the affected steps. Use a free loopback port,
new directories named `test-state` and `test-public` under an ignored
`test-output/` subdirectory, and the current checkout. Set
`CORPSEC_BIND_HOST=127.0.0.1`, `CORPSEC_ENVIRONMENT=development`,
`CORPSEC_TEST_MODE=true`, `CORPSEC_ENABLE_INITIAL_SETUP=true`, and explicit
`CORPSEC_PORT`, `CORPSEC_STATE_DIR`, and `CORPSEC_PUBLIC_DIR`. Start with a clean
environment and fresh test secrets. Set a separate disposable
`CORPSEC_MAINTENANCE_BUNDLE_SECRET` of at least 32 characters if capturing a
maintenance bundle preview. Keep the shared test store intact. Work only with
isolated test data and avoid production services, credentials, and files.

## Exercise the workflows in the browser

1. On an empty test instance, capture Initial Setup and create the test CA
   through the UI. Use `Example Workshop`, `US`, `Test State`, `Test City`,
   `pki@example.test`, `pki.example.test`, and `backup-pki.example.test`.
   Name the CAs `Example Workshop Test Root CA` and
   `Example Workshop Test Issuing CA`. Retain the disposable Issuing CA key and
   passphrase only for this session so you can issue and revoke through the UI.
   The CLI `demo` command can show additional status examples, but its CA
   private keys are discarded and cannot authorize follow-up operations.
2. Issue at least two signer certificates. Use display names such as
   `Demo Signer A` and `Demo Signer B`, emails `signer-a@example.test` and
   `signer-b@example.test`, and generic roles such as `Records Officer` and
   `Document Reviewer`. Leave one signer valid. Demonstrate the optional
   encrypted PKCS#12 control with disposable values.
3. Renew or reissue one test signer with a new key. Verify the old certificate
   remains present. Select the test signer intended for revocation, review the
   confirmation, and revoke it with a fixture reason such as
   `cessationOfOperation`. Verify the revoked status and the new Issuing CA CRL.
   Refresh the Issuing CA CRL through the CRLs page and verify its new number.
4. Review the Publication and Maintenance pages. To demonstrate the full-bundle
   import preview, use an archive exported from the isolated test instance.
   Capture the preview before confirming an import. If you run the import or
   exercise reset, use a separate disposable store. Serve the synthetic
   `test-public/` directory with a loopback static server to capture the
   generated validation index. Keep its sample hostnames in `example.test`.
5. Capture a rejected request with a harmless test input, such as trying to
   open Initial Setup after initializing the isolated test store.

## Capture the pages

Use a disposable browser session and a consistent desktop viewport, such as
1440 by 1000. Save ordered PNGs in `docs/screenshots/` and include the TEST MODE
banner on admin pages. Use full-page captures or focused crops where they make
long forms and tables easier to read.

- `01-sign-in.png`, `02-initial-setup.png`, `03-ca-key-result.png`
- `04-dashboard.png`, `05-certificates.png`, `06-certificate-details.png`
- `07-issue.png`, `08-issue-result.png`
- `09-renew-select.png`, `10-renew-form.png`, `11-renew-result.png`
- `12-revoke-select.png`, `13-revoke-confirm.png`, `14-revoke-result.png`
- `15-crls.png`, `16-crl-refresh-result.png`
- `17-publication.png`, `18-public-validation.png`
- `19-maintenance.png`, `20-maintenance-preview.png`
- `21-test-pki.png`, `22-documentation.png`, `23-request-rejected.png`

Capture credential forms before entering secrets. On one-time result pages,
irreversibly mask the entire secret-output fields before taking a screenshot.
Keep the warning and button labels visible. Disable browser video, tracing,
network dumps, and screenshot-on-failure during credential flows. Crop to the
page content and mask local hostnames, IPs, filesystem paths, or user-specific
metadata wherever the application displays them. Inspect every final image for
private keys, encoded credential data, passphrases, credentials, real identities,
and browser chrome. Keep raw captures, downloads, archives, and temporary
credential files out of the repository. Close the disposable browser session
and discard temporary demo secrets after verification.

## Update the guide

Expand `README.md` around the actual workflow. Include a quick walkthrough and
embed the key screenshots with descriptive alt text. If the whole walkthrough
is too long for the README, put the detailed steps and remaining images in
`docs/usage-guide.md` and link it prominently from the README. Explain setup,
issuance and one-time key custody, renewal versus revocation, CRL updates,
public validation files, and the difference between public export and private
maintenance recovery. Preserve the existing deployment and operations guidance.

Verify every relative image and document link, run the project checks, and
review the final diff. List any screen you could not capture and its blocker.
Leave the reviewed documentation and images ready for a separate GitHub push.
