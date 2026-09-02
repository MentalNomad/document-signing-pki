# Windows and LibreOffice signing

## Obtain the credential

Issue or renew the signer credential from a Private/Incognito browser window. Save the encrypted PKCS#8 private key to approved offline custody. If Windows/LibreOffice use is required, explicitly request the one-time encrypted PKCS#12/PFX and click its download button. The application does not retain either artifact.

Transfer the PFX through encrypted removable media or another authenticated encrypted channel. Do not email it or place it in routine cloud synchronization. Remove transport copies after a verified import while preserving the approved offline recovery copy.

## Import on Windows

1. Double-click the `.p12` file and choose Current User.
2. Enter its export password.
3. Prefer leaving the imported key non-exportable.
4. Place the signer certificate in Personal when Windows does not choose automatically.
5. Separately obtain `ca/root-ca.cer`, compare its SHA-256 fingerprint over an independent channel, and deliberately install it in Trusted Root Certification Authorities only on organization-controlled systems.
6. Verify in PowerShell that the signer certificate reports `HasPrivateKey : True`.

The signer certificate should appear under `certmgr.msc` → **Personal** → **Certificates**. Inspect likely signer certificates in PowerShell with:

```powershell
Get-ChildItem Cert:\CurrentUser\My |
  Format-List Subject,Issuer,SerialNumber,Thumbprint,NotBefore,NotAfter,HasPrivateKey
```

External recipients must follow their own trust policy. Do not instruct a bank or other third party to install the private Root unless its security policy authorizes that action.

## Sign a PDF

LibreOffice does not request AIA or CRL URLs during signing. Both redundant locations are already embedded in the signer certificate.

1. Finalize and save the editable source.
2. Choose **File → Export As → Export as PDF**.
3. Select an approved PDF/A level if records policy requires it.
4. On **Digital Signatures**, select the Corporate Secretary or other authorized signer certificate.
5. Confirm the subject, Issuing CA, serial, and expiration.
6. Add the approved reason, location, contact, and RFC 3161 timestamp authority when policy requires them.
7. Export under a new signed filename; do not overwrite the unsigned final record.

An existing PDF can be signed through **File → Digital Signatures → Sign Existing PDF**.

Configure an approved RFC 3161 timestamp authority under **Tools → Options → LibreOffice → Security → TSAs**. A private organizational CA does not itself provide a trusted timestamp; document the TSA operator, URL, certificate chain, terms, and test results.

## Validate independently

Open the PDF in an independent validator such as Adobe Acrobat Reader. Confirm document integrity, signer subject and fingerprint, chain to the deliberately trusted private Root, timestamp status, and revocation retrieval.

Verify the public certificate chain on Debian:

```bash
openssl verify \
  -CAfile pki-public/ca/root-ca.pem \
  -untrusted pki-public/ca/document-signing-ca.pem \
  pki-public/certs/<signer-file>.pem

openssl crl -inform DER \
  -in pki-public/crl/document-signing-ca.crl \
  -noout -issuer -lastupdate -nextupdate -crlnumber
```

Inspect the signer certificate and confirm both Issuing CA AIA URLs and both Issuing CA CRL distribution points:

```bash
openssl x509 -in pki-public/certs/<signer-file>.pem -noout -text
```

Record the signed PDF's SHA-256 hash, signing time, signer serial/fingerprint, authorizing resolution, timestamp authority, recipient, and transmission method.
