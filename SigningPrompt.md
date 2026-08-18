# Corporate Secretary PKI Administration Web Application

Build a small, security-focused, self-hosted web application for administering an organization's private X.509 document-signing PKI.

The production target is a Debian Linux server, preferably deployable using Docker Compose. Development will be performed through the Codex Desktop application using Remote SSH to the Debian development host.

The application is intended only for trusted administrators. It is not a public-facing service.

## Existing PKI design

The application must implement and remain compatible with the PKI design documented in the supplied Corporate Secretary PKI Manual.

The hierarchy is:

```text
Offline Root CA
    |
    +-- Document Signing Issuing CA
            |
            +-- Secretary signing certificate
            +-- President signing certificate
            +-- Treasurer signing certificate
            +-- other authorized signer certificates
```

The PKI publishes redundant machine-readable resources at:

```text
http://pki.ourdomain.org/
http://pki.otherdomain.org/
```

Issued certificates must contain both publication locations where applicable, including redundant:

- Authority Information Access / `caIssuers`
- CRL Distribution Points

The human-facing sites may additionally use HTTPS.

Do not silently change the certificate profile, extensions, hierarchy, algorithms, key usages, publication paths, or other decisions specified by the supplied PKI manual. If implementation reveals that a documented choice is invalid or substantially suboptimal, stop and explain the issue before changing it.

---

# 1. Security model

This is the most important requirement.

## Private keys must never be persisted by the application

The application must NEVER store CA or signer private keys in:

- the PKI publication directory;
- the application state directory;
- a database;
- logs;
- temporary files;
- Docker layers;
- environment variables;
- cookies;
- browser localStorage;
- browser sessionStorage;
- IndexedDB;
- service-worker caches;
- crash reports;
- application telemetry;
- shell history.

Private-key material may exist transiently in RAM only while an operation requiring it is being performed.

Where an existing CA private key is needed, the administrator must paste or otherwise supply it for that operation.

After the operation completes, the application must discard references to the key and perform reasonable best-effort memory clearing where technically possible.

Do not claim that a garbage-collected operating system, browser, or runtime can guarantee complete RAM erasure. Document the limits honestly.

## Generating new private keys

When the application creates a new keypair:

1. Generate the key securely.
2. Save only the public certificate/public material and required CA metadata.
3. Present the private key to the administrator exactly once.
4. Offer an explicit Copy action.
5. If useful for Windows/LibreOffice, optionally provide an explicitly requested one-time encrypted PKCS#12/PFX export generated in memory.
6. Warn the administrator that the application cannot recover the private key after leaving the page.
7. Require confirmation that the administrator has secured the private material before leaving the workflow.

Do not silently download private-key material.

Prefer encrypted PKCS#8 PEM for private-key text output.

## Browser handling

The site cannot actually determine or enforce whether the user has opened a private/incognito browser window. Do not pretend otherwise.

Instead:

- display a prominent recommendation to use Private/Incognito mode for private-key operations;
- send `Cache-Control: no-store` and appropriate related headers on all sensitive responses;
- do not use persistent browser storage;
- do not register a service worker;
- disable autocomplete on secret-entry fields where possible;
- use no analytics;
- use no telemetry;
- load no third-party JavaScript, fonts, CSS, CDNs, trackers, or resources;
- keep all assets local;
- use a restrictive Content Security Policy.

No private-key value may appear in a URL or query string.

## Network exposure

The application must default to binding only to localhost.

Provide a documented configuration option for trusted-LAN access.

If accessed over a network rather than localhost, require TLS and administrator authentication.

Do not expose the application directly to the public Internet.

Add CSRF protection to state-changing browser operations.

---

# 2. Storage architecture

Maintain two separate persistent locations.

## Public PKI publication directory

Configurable path, for example:

```text
/srv/pki-public/
```

This is the directory whose contents will ultimately be replicated to:

```text
pki.ourdomain.org
pki.otherdomain.org
```

It contains only material safe for public distribution, such as:

- root CA certificate;
- issuing CA certificate;
- signer certificates;
- certificate chains;
- CRLs;
- public PEM/DER files;
- fingerprints;
- generated PKI index/status data;
- optional static HTML publication pages.

No private key may ever appear here.

## Private-but-non-secret CA state

Use a separate configurable persistent directory, for example:

```text
/var/lib/corpsec-pki/
```

This may contain information required to administer the CA, including:

- certificate serial numbers;
- CRL numbers;
- issued-certificate database/index;
- revocation status;
- revocation dates and reasons;
- certificate metadata;
- application configuration;
- audit records that contain no secret material.

This directory MUST NOT contain private keys.

Clearly document which data is authoritative and how it can be backed up and restored.

The application should be capable of reconstructing as much state as reasonably possible from existing certificates and CRLs, but do not rely on the public directory alone if doing so would make correct CA operation impossible.

---

# 3. Dashboard / certificate inventory

Provide a dashboard displaying the contents and PKI state.

The administrator supplies or configures the PKI publication path.

Show a table containing, where available:

- certificate common name;
- assignee/person name;
- assignee email address;
- organization;
- organizational unit/title;
- certificate type:
  - root CA;
  - issuing CA;
  - document signer;
- serial number;
- SHA-256 fingerprint;
- Subject Key Identifier;
- issuer;
- Not Before;
- Not After;
- days remaining;
- status:
  - valid;
  - expiring soon;
  - expired;
  - revoked;
  - malformed/unknown;
- revocation date;
- revocation reason.

Provide useful filtering and sorting.

Visually flag certificates nearing expiration.

Do not infer revocation merely from the presence or absence of a file; use the authoritative CA/revocation state.

---

# 4. Certificate inspection

Allow the administrator to select a certificate and inspect:

- full subject;
- full issuer;
- serial number;
- SHA-256 fingerprint;
- public-key algorithm and size;
- signature algorithm;
- validity period;
- Basic Constraints;
- Key Usage;
- Extended Key Usage;
- Subject Key Identifier;
- Authority Key Identifier;
- AIA;
- CRL Distribution Points;
- SAN/email fields where present;
- current chain-validation result.

Provide the equivalent independent OpenSSL verification command when useful.

---

# 5. Revoke certificates

Allow one or more end-entity signing certificates to be selected for revocation.

The workflow must:

1. show exactly which certificates will be revoked;
2. request a revocation reason;
3. require explicit confirmation;
4. request the Document Signing Issuing CA private key;
5. request its passphrase if encrypted;
6. validate that the supplied private key corresponds to the Issuing CA certificate;
7. revoke the selected certificates;
8. update persistent CA state;
9. generate a new CRL;
10. publish the new CRL into the public PKI tree;
11. generate/update both publication-site metadata as appropriate;
12. verify the resulting CRL cryptographically;
13. display the resulting status and verification results;
14. discard private-key material.

Do not permit revocation of the Root CA or Issuing CA through the normal end-entity workflow. Those require a separate advanced/emergency procedure.

Support standard CRL revocation reasons.

---

# 6. Renew / reissue certificates

Allow one or more signer certificates to be renewed.

For each certificate:

- prepopulate identity information from the existing certificate;
- allow authorized fields to be changed;
- default to generating a NEW keypair;
- clearly distinguish renewal/reissue from key reuse.

Default workflow:

1. generate a new signer keypair;
2. create the replacement certificate;
3. request the Issuing CA private key and passphrase;
4. validate the issuer key;
5. sign the new certificate;
6. update CA state;
7. save public artifacts;
8. present the new signer private key exactly once;
9. optionally generate an encrypted PKCS#12/PFX in memory for Windows/LibreOffice;
10. validate the new chain;
11. display fingerprints and expiration;
12. discard private material.

Provide an advanced option to reuse an existing signer private key only when the administrator explicitly supplies it and understands the tradeoff.

Do not automatically revoke the old certificate merely because a replacement was issued. Offer revocation as a separate explicit action.

---

# 7. Create a new document-signing certificate

Provide a page to issue a new end-entity signing certificate.

Collect at least:

- person's name;
- email address;
- organizational title/role;
- organization;
- certificate validity period.

Use the certificate profile from the supplied PKI manual.

The workflow must:

1. generate the signer keypair;
2. create the signing request/certificate material;
3. ask for the Issuing CA private key;
4. validate the supplied issuer key;
5. issue the certificate;
6. update serial/index state;
7. save only public certificate artifacts and non-secret metadata;
8. verify the chain;
9. show certificate fingerprint and relevant identifiers;
10. present the private key exactly once;
11. optionally provide an explicitly requested encrypted PKCS#12/PFX export;
12. discard all private-key material.

The resulting signing certificate must contain the correct redundant AIA and CRL URLs for:

```text
pki.ourdomain.org
pki.otherdomain.org
```

---

# 8. Initial PKI setup

Provide a clearly separated Initial Setup workflow for creating a fresh PKI.

Because the Root CA is intended to remain offline, treat root creation as a special security operation.

The setup workflow must create:

1. Root CA keypair and self-signed Root certificate.
2. Document Signing Issuing CA keypair.
3. Issuing CA CSR.
4. Issuing CA certificate signed by the Root.
5. Initial empty CA database/state.
6. Initial CRLs where appropriate.
7. Public PKI directory tree.
8. Publication metadata/index pages.

The application must save only public certificates and non-secret CA state.

Present the Root private key and Issuing CA private key to the administrator for secure copy-out and offline storage.

After setup, neither private key may remain on the server filesystem.

Strongly prefer providing the Root-generation workflow in a form that can also be run completely offline, such as:

- a standalone local/offline setup mode; or
- a locally served setup page that requires no network access and no external assets.

Document that the Root private key should ordinarily never again be supplied to the online administration service except for exceptional operations such as replacing the Issuing CA.

Require explicit administrator acknowledgement that both CA private keys have been securely saved before finalizing setup.

---

# 9. Public `pki/` tree

Create and maintain a clean public directory suitable for mirroring unchanged to both publication hosts.

Use the final structure specified by the supplied PKI manual. If the manual does not dictate exact filenames, propose and document a structure such as:

```text
pki/
├── index.html
├── ca/
│   ├── root-ca.cer
│   ├── root-ca.pem
│   ├── document-signing-ca.cer
│   ├── document-signing-ca.pem
│   └── chain.pem
├── certs/
│   ├── secretary-....cer
│   └── ...
├── crl/
│   ├── root-ca.crl
│   └── document-signing-ca.crl
└── status/
    └── certificates.json
```

The public index should explain:

- what the PKI is;
- Root and Issuing CA identities;
- SHA-256 fingerprints;
- current CRLs;
- current signer certificates;
- revoked/expired historical certificates where appropriate;
- how a recipient can independently validate a signed document.

All public artifacts must be identical when mirrored to the two publication hosts.

---

# 10. LibreOffice interoperability

The primary external signing workflow is Windows LibreOffice.

The application must generate credentials that can be used by LibreOffice to create X.509/PDF digital signatures.

Document and test the workflow for:

1. obtaining the signer credential from this application;
2. converting/exporting it as appropriate to PKCS#12/PFX;
3. importing it into the Windows certificate environment used by LibreOffice;
4. exporting/signing a PDF in LibreOffice;
5. inspecting the PDF signature;
6. verifying the certificate chain;
7. confirming that the certificate contains both AIA publication locations and both CRL publication locations;
8. confirming that the PDF itself carries the signer certificate/chain as expected;
9. testing revocation behavior.

The redundant publication locations are certificate extensions established when the certificate is issued. The LibreOffice user must NOT have to manually specify the two PKI URLs for every PDF signature.

Include independent OpenSSL commands for verifying the certificates and CRLs.

---

# 11. Dummy/test PKI

Provide a complete TEST MODE capable of creating a disposable dummy PKI store.

It must generate:

- dummy Root CA;
- dummy Issuing CA;
- multiple dummy signer certificates;
- signer with long validity;
- signer expiring soon;
- expired signer;
- revoked signer;
- CRL;
- realistic metadata.

Tests must cover:

- initial setup;
- certificate issuance;
- parsing/index display;
- chain verification;
- renewal/reissue;
- revocation;
- CRL generation;
- malformed certificate handling;
- wrong CA private key;
- encrypted private keys;
- publication tree generation;
- restart/reload of persistent non-secret state.

The dummy environment must never overwrite a configured production PKI store.

Clearly display TEST MODE in the UI when active.

---

# 12. Automated security tests

Add tests specifically designed to catch accidental secret persistence.

During test operations, use uniquely identifiable dummy private-key material and then search:

- project files;
- state directories;
- public PKI directories;
- logs;
- Docker writable layers where practical;
- temporary directories;
- generated HTML;
- browser-facing API responses other than the one-time secret response.

The test must fail if private-key material appears anywhere unexpected.

Ensure secret fields are redacted from exceptions and logs.

Do not log complete HTTP request bodies on sensitive routes.

---

# 13. Technology preferences

Prefer a small, auditable stack over a large framework.

A suitable implementation might be:

- Python 3;
- FastAPI or Flask;
- Jinja templates plus minimal JavaScript or HTMX;
- Python `cryptography` library for X.509 operations;
- OpenSSL command-line tools for independent verification/testing;
- SQLite or similarly simple persistent storage for non-secret CA metadata;
- Docker / Docker Compose for deployment.

These are preferences, not absolute requirements. If another architecture materially improves private-key isolation, reliability, or maintainability, explain the tradeoff before adopting it.

Avoid shelling out with secret command-line arguments.

Never place a passphrase or private key in process command arguments.

---

# 14. User interface

Keep the interface utilitarian and administrative rather than decorative.

Main navigation:

- Dashboard
- Certificates
- Issue Certificate
- Renew
- Revoke
- CRLs
- Initial Setup
- Publication Status
- Test PKI
- Documentation

All destructive operations must have confirmation screens.

Display cryptographic identifiers in copyable form.

Use explicit success/error results rather than silent failures.

---

# 15. Audit log

Maintain a non-secret audit log recording administrative actions such as:

- certificate issued;
- certificate renewed/reissued;
- certificate revoked;
- CRL generated;
- publication files generated;
- configuration changed.

Record:

- timestamp;
- operation;
- certificate serial/fingerprint;
- result.

Do NOT record:

- private keys;
- passphrases;
- private-key-derived plaintext;
- sensitive HTTP bodies.

---

# 16. Deployment

Provide:

- Dockerfile;
- `docker-compose.yml`;
- sample configuration;
- non-root container execution;
- persistent mounts for public PKI and non-secret state;
- health check;
- backup/restore documentation;
- Debian-native development instructions.

The container image itself must contain no organization private keys.

The production configuration should make the two PKI publication hostnames configurable rather than hard-coded, while the defaults/examples use:

```text
pki.ourdomain.org
pki.otherdomain.org
```

---

# 17. Development process

Do not implement the entire system blindly in one pass.

First:

1. Read both supplied Corporate Secretary PKI Manual files.
2. Summarize the required certificate profiles and hierarchy.
3. Produce a short architecture/threat-model document.
4. Identify any conflict between this specification and the manuals.
5. Design the persistent state schema.
6. Define the public PKI directory layout.
7. Define tests for private-key non-persistence.

Then implement incrementally with tests.

After each major PKI operation, validate results independently using OpenSSL rather than relying solely on the application's own parser.

Create Git commits at useful milestones.

---

# 18. Deliverables

The completed repository should include:

```text
README.md
SECURITY.md
THREAT_MODEL.md
docs/
    Corporate_Secretary_PKI_Manual.md
    Corporate_Secretary_PKI_Manual.html
    deployment.md
    libreoffice-signing.md
    disaster-recovery.md
app/
tests/
Dockerfile
docker-compose.yml
.example.env
```

Also provide a reproducible demonstration that:

1. creates a dummy PKI;
2. issues several signer certificates;
3. renews one;
4. revokes another;
5. regenerates the CRL;
6. verifies all expected chains and failures with OpenSSL;
7. confirms that no private key was persisted by the application.