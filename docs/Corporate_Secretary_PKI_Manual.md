# Corporate Secretary PKI Manual

**Version:** 1.0  
**Prepared for:** A small organization issuing signed corporate letters, certificates, resolutions, and attestations  
**CA workstation:** Ubuntu terminal  
**Signing workstation:** Windows with LibreOffice  
**Publication points:** `pki.ourdomain.org` and `pki.otherdomain.org`

> **Scope.** This manual creates a private organizational X.509 public-key infrastructure using OpenSSL 3.x: an offline Root CA, a Document Signing Issuing CA, and a Corporate Secretary signing credential. It also creates certificate revocation lists, publishes identical public PKI data at two locations, exports a PKCS#12 credential for Windows, and signs PDFs with LibreOffice.
>
> A private CA provides strong integrity and an organization-controlled identity assertion, but outside recipients will not automatically trust it. A bank or other recipient must trust the organization Root CA, compare its fingerprint through an independent channel, or accept the signed PDF under its own procedures. For automatic Adobe trust, purchase an AATL-compatible certificate from a public provider.

---

## 1. Architecture and design decisions

The hierarchy created here is:

```text
Offline Organization Root CA
        |
        +-- Document Signing Issuing CA
                |
                +-- Corporate Secretary signing certificate
                +-- Future President/Treasurer/officer certificates
```

The Root CA signs only the Issuing CA and root CRLs. Its private key should be disconnected and offline except for planned CA operations. The Issuing CA signs officer certificates and publishes a frequently refreshed CRL.

### Certificate profiles

| Certificate | Key | Suggested validity | Purpose |
|---|---:|---:|---|
| Root CA | RSA 4096 | 15 years | Offline trust anchor |
| Document Signing Issuing CA | RSA 4096 | 7 years | Issues officer signing certificates |
| Secretary | RSA 3072 | 2 years | Signs PDFs and official documents |

RSA is selected for broad interoperability with Windows, LibreOffice, Adobe software, and older institutional systems. SHA-256 is used for signatures. An Extended Key Usage extension is intentionally omitted from the officer certificate because there is no universally recognized general-purpose `documentSigning` EKU in the ordinary Internet PKI profile; `digitalSignature` and the X.509 bit conventionally named `nonRepudiation` (also displayed by some software as “content commitment”) are asserted in Key Usage instead.

### Dual publication locations

Every non-root certificate issued by this manual contains both publication locations:

```text
http://pki.ourdomain.org/...
http://pki.otherdomain.org/...
```

The locations are carried in:

- **Authority Information Access (AIA):** where software may retrieve the issuer certificate.
- **CRL Distribution Points (CDP):** where software may retrieve the issuer's current revocation list.

Both hosts must publish byte-for-byte identical public files. They are alternatives, not a guaranteed ordered failover pair; validator behavior varies.

Use HTTP for machine-retrieval AIA/CDP URLs. The certificates and CRLs are themselves cryptographically signed, and plain HTTP avoids circular TLS-validation dependencies. A human-facing status page may redirect to or also be served through HTTPS.

---

## 2. Before beginning

### 2.1 Substitute your real values

This manual uses these placeholders:

| Placeholder | Replace with |
|---|---|
| `Example Organization, Inc.` | Exact legal organization name |
| `US` | Two-letter country code |
| `Virginia` | State of incorporation or organizational location |
| `City` | City |
| `Edward Example` | Secretary's exact name |
| `secretary@ourdomain.org` | Official email address |
| `ourdomain.org` | Primary organization-controlled domain |
| `otherdomain.org` | Independent backup domain |

The subject name should be stable and accurate. A role change does not automatically invalidate a certificate, so organizational policy should require prompt revocation when an officer leaves the role.

### 2.2 Decide where the CA will live

Recommended arrangement:

- Build the hierarchy initially in an Ubuntu environment with no shared folders or cloud synchronization.
- After creation, move the Root CA directory to encrypted removable media and remove it from the online machine.
- Keep the Issuing CA on a dedicated, encrypted administrative system used only when issuing or revoking certificates.
- Never place private keys in the web publication tree.

WSL is acceptable for testing, but an ordinary Ubuntu installation or dedicated Ubuntu VM is preferable for final CA operation because Windows can access WSL files and because WSL backup/snapshot behavior may copy sensitive material unexpectedly.

### 2.3 Install required packages

```bash
sudo apt update
sudo apt install --yes openssl ca-certificates curl rsync tree
openssl version -a
```

Use OpenSSL 3.x. Record the reported version in the CA operations log.

### 2.4 Set a restrictive shell umask

```bash
umask 077
```

This makes newly created files readable only by the current user unless explicitly changed.

---

## 3. Create the PKI workspace

Choose a local path on an encrypted filesystem. The example uses `$HOME/org-pki`.

```bash
export PKI_HOME="$HOME/org-pki"
mkdir -p "$PKI_HOME"
chmod 700 "$PKI_HOME"
cd "$PKI_HOME"
```

Set the values used by the OpenSSL configuration files:

```bash
export PKI_COUNTRY="US"
export PKI_STATE="Virginia"
export PKI_LOCALITY="City"
export PKI_ORG="Example Organization, Inc."
export PKI_ROOT_CN="Example Organization Root CA 2026"
export PKI_ISSUING_CN="Example Organization Document Signing CA 2026"
export PKI_SECRETARY_NAME="Edward Example"
export PKI_SECRETARY_EMAIL="secretary@ourdomain.org"
export PKI_PRIMARY_HOST="pki.ourdomain.org"
export PKI_BACKUP_HOST="pki.otherdomain.org"
```

Save those values, without passwords, for later administrative sessions:

```bash
cat > "$PKI_HOME/pki-environment.sh" <<EOF
export PKI_HOME="$PKI_HOME"
export PKI_COUNTRY="$PKI_COUNTRY"
export PKI_STATE="$PKI_STATE"
export PKI_LOCALITY="$PKI_LOCALITY"
export PKI_ORG="$PKI_ORG"
export PKI_ROOT_CN="$PKI_ROOT_CN"
export PKI_ISSUING_CN="$PKI_ISSUING_CN"
export PKI_SECRETARY_NAME="$PKI_SECRETARY_NAME"
export PKI_SECRETARY_EMAIL="$PKI_SECRETARY_EMAIL"
export PKI_PRIMARY_HOST="$PKI_PRIMARY_HOST"
export PKI_BACKUP_HOST="$PKI_BACKUP_HOST"
EOF
chmod 600 "$PKI_HOME/pki-environment.sh"
```

In future sessions:

```bash
source "$HOME/org-pki/pki-environment.sh"
umask 077
```

---

## 4. Create the CA directory structure

```bash
cd "$PKI_HOME"

mkdir -p root/{certs,crl,newcerts,private,csr}
mkdir -p issuing/{certs,crl,newcerts,private,csr}
mkdir -p officers/secretary/{private,csr,certs,export}
mkdir -p publication/{ca,crl,certs,policy}
mkdir -p logs

chmod 700 root/private issuing/private officers/secretary/private

touch root/index.txt issuing/index.txt
echo 1000 > root/serial
echo 1000 > root/crlnumber
echo 2000 > issuing/serial
echo 2000 > issuing/crlnumber
```

The `index.txt`, `serial`, and `crlnumber` files are part of the OpenSSL CA database. Back them up with the CA private keys and configurations.

---

## 5. Create the Root CA configuration

Create `$PKI_HOME/root/openssl.cnf`:

```bash
cat > "$PKI_HOME/root/openssl.cnf" <<'EOF'
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = $ENV::PKI_HOME/root
certs             = $dir/certs
crl_dir           = $dir/crl
new_certs_dir     = $dir/newcerts
database          = $dir/index.txt
serial            = $dir/serial
crlnumber         = $dir/crlnumber
certificate       = $dir/certs/root-ca.cert.pem
private_key       = $dir/private/root-ca.key.pem
crl               = $dir/crl/root-ca.crl.pem

unique_subject    = no
default_md        = sha256
default_days      = 2557
default_crl_days  = 180
policy            = policy_strict
email_in_dn       = no
copy_extensions   = none
name_opt          = ca_default
cert_opt          = ca_default
preserve          = no

[ policy_strict ]
countryName             = match
stateOrProvinceName     = match
organizationName        = match
organizationalUnitName  = optional
commonName              = supplied
emailAddress            = optional

[ req ]
default_bits       = 4096
default_md         = sha256
string_mask        = utf8only
prompt             = no
distinguished_name = root_dn
x509_extensions    = v3_root_ca

[ root_dn ]
C  = $ENV::PKI_COUNTRY
ST = $ENV::PKI_STATE
L  = $ENV::PKI_LOCALITY
O  = $ENV::PKI_ORG
OU = Public Key Infrastructure
CN = $ENV::PKI_ROOT_CN

[ v3_root_ca ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:true, pathlen:1
keyUsage               = critical, keyCertSign, cRLSign
crlDistributionPoints  = @root_crl_dp
certificatePolicies    = @root_policies

[ root_crl_dp ]
URI.0 = http://$ENV::PKI_PRIMARY_HOST/crl/root-ca.crl
URI.1 = http://$ENV::PKI_BACKUP_HOST/crl/root-ca.crl

[ root_policies ]
policyIdentifier = 2.5.29.32.0
CPS.1 = http://$ENV::PKI_PRIMARY_HOST/policy/cps.html
CPS.2 = http://$ENV::PKI_BACKUP_HOST/policy/cps.html

[ v3_intermediate_ca ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
authorityInfoAccess    = @root_aia
crlDistributionPoints  = @root_crl_dp
certificatePolicies    = @root_policies

[ root_aia ]
caIssuers;URI.0 = http://$ENV::PKI_PRIMARY_HOST/ca/root-ca.cer
caIssuers;URI.1 = http://$ENV::PKI_BACKUP_HOST/ca/root-ca.cer
EOF

chmod 600 "$PKI_HOME/root/openssl.cnf"
```

The `anyPolicy` object identifier (`2.5.29.32.0`) is used here because this is a small private PKI without a separately registered policy OID. The human-readable Certificate Practice Statement is still published. A larger organization should register and use a private enterprise OID.

---

## 6. Generate the offline Root CA

### 6.1 Generate the encrypted Root private key

```bash
openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:4096 \
  -aes-256-cbc \
  -out "$PKI_HOME/root/private/root-ca.key.pem"

chmod 400 "$PKI_HOME/root/private/root-ca.key.pem"
```

Use a long, unique passphrase stored in an offline password manager or sealed recovery record. Do not reuse the Issuing CA or officer-key password.

### 6.2 Create the self-signed Root certificate

```bash
openssl req \
  -config "$PKI_HOME/root/openssl.cnf" \
  -key "$PKI_HOME/root/private/root-ca.key.pem" \
  -new -x509 \
  -days 5475 \
  -sha256 \
  -extensions v3_root_ca \
  -out "$PKI_HOME/root/certs/root-ca.cert.pem"

chmod 444 "$PKI_HOME/root/certs/root-ca.cert.pem"
```

### 6.3 Inspect the Root certificate

```bash
openssl x509 \
  -in "$PKI_HOME/root/certs/root-ca.cert.pem" \
  -noout -subject -issuer -serial -dates -fingerprint -sha256

openssl x509 \
  -in "$PKI_HOME/root/certs/root-ca.cert.pem" \
  -noout -text | less
```

Verify:

- Subject and issuer are identical.
- `CA:TRUE, pathlen:1` appears under Basic Constraints.
- Key Usage contains `Certificate Sign` and `CRL Sign` only.
- Both root CRL URLs appear.
- The dates and organization name are correct.

### 6.4 Create the initial Root CRL

```bash
openssl ca \
  -config "$PKI_HOME/root/openssl.cnf" \
  -gencrl \
  -out "$PKI_HOME/root/crl/root-ca.crl.pem"

chmod 444 "$PKI_HOME/root/crl/root-ca.crl.pem"
```

---

## 7. Create the Document Signing Issuing CA configuration

Create `$PKI_HOME/issuing/openssl.cnf`:

```bash
cat > "$PKI_HOME/issuing/openssl.cnf" <<'EOF'
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = $ENV::PKI_HOME/issuing
certs             = $dir/certs
crl_dir           = $dir/crl
new_certs_dir     = $dir/newcerts
database          = $dir/index.txt
serial            = $dir/serial
crlnumber         = $dir/crlnumber
certificate       = $dir/certs/issuing-ca.cert.pem
private_key       = $dir/private/issuing-ca.key.pem
crl               = $dir/crl/issuing-ca.crl.pem

unique_subject    = no
default_md        = sha256
default_days      = 730
default_crl_days  = 30
policy            = policy_officer
email_in_dn       = no
copy_extensions   = none
name_opt          = ca_default
cert_opt          = ca_default
preserve          = no

[ policy_officer ]
countryName             = match
stateOrProvinceName     = match
organizationName        = match
organizationalUnitName  = optional
commonName              = supplied
emailAddress            = optional

[ req ]
default_bits       = 4096
default_md         = sha256
string_mask        = utf8only
prompt             = no
distinguished_name = issuing_dn

[ issuing_dn ]
C  = $ENV::PKI_COUNTRY
ST = $ENV::PKI_STATE
L  = $ENV::PKI_LOCALITY
O  = $ENV::PKI_ORG
OU = Public Key Infrastructure
CN = $ENV::PKI_ISSUING_CN

[ officer_document_signing ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature, nonRepudiation
authorityInfoAccess    = @issuing_aia
crlDistributionPoints  = @issuing_crl_dp
certificatePolicies    = @issuing_policies

[ issuing_aia ]
caIssuers;URI.0 = http://$ENV::PKI_PRIMARY_HOST/ca/document-signing-ca.cer
caIssuers;URI.1 = http://$ENV::PKI_BACKUP_HOST/ca/document-signing-ca.cer

[ issuing_crl_dp ]
URI.0 = http://$ENV::PKI_PRIMARY_HOST/crl/document-signing-ca.crl
URI.1 = http://$ENV::PKI_BACKUP_HOST/crl/document-signing-ca.crl

[ issuing_policies ]
policyIdentifier = 2.5.29.32.0
CPS.1 = http://$ENV::PKI_PRIMARY_HOST/policy/cps.html
CPS.2 = http://$ENV::PKI_BACKUP_HOST/policy/cps.html
EOF

chmod 600 "$PKI_HOME/issuing/openssl.cnf"
```

---

## 8. Generate and issue the Document Signing Issuing CA

### 8.1 Generate its encrypted private key

```bash
openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:4096 \
  -aes-256-cbc \
  -out "$PKI_HOME/issuing/private/issuing-ca.key.pem"

chmod 400 "$PKI_HOME/issuing/private/issuing-ca.key.pem"
```

### 8.2 Create its CSR

```bash
openssl req \
  -config "$PKI_HOME/issuing/openssl.cnf" \
  -new -sha256 \
  -key "$PKI_HOME/issuing/private/issuing-ca.key.pem" \
  -out "$PKI_HOME/issuing/csr/issuing-ca.csr.pem"
```

Inspect it:

```bash
openssl req \
  -in "$PKI_HOME/issuing/csr/issuing-ca.csr.pem" \
  -noout -subject -verify -text | less
```

### 8.3 Have the offline Root issue the Issuing CA certificate

```bash
openssl ca \
  -config "$PKI_HOME/root/openssl.cnf" \
  -extensions v3_intermediate_ca \
  -days 2557 \
  -notext \
  -md sha256 \
  -in "$PKI_HOME/issuing/csr/issuing-ca.csr.pem" \
  -out "$PKI_HOME/issuing/certs/issuing-ca.cert.pem"

chmod 444 "$PKI_HOME/issuing/certs/issuing-ca.cert.pem"
```

OpenSSL asks you to confirm issuance and update the database. Carefully inspect the displayed subject before answering `y`.

### 8.4 Build and verify the CA chain

```bash
cat \
  "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
  "$PKI_HOME/root/certs/root-ca.cert.pem" \
  > "$PKI_HOME/issuing/certs/ca-chain.cert.pem"

chmod 444 "$PKI_HOME/issuing/certs/ca-chain.cert.pem"

openssl verify \
  -CAfile "$PKI_HOME/root/certs/root-ca.cert.pem" \
  "$PKI_HOME/issuing/certs/issuing-ca.cert.pem"
```

Expected result:

```text
.../issuing-ca.cert.pem: OK
```

### 8.5 Inspect the Issuing CA certificate

```bash
openssl x509 \
  -in "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
  -noout -subject -issuer -serial -dates -fingerprint -sha256

openssl x509 \
  -in "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
  -noout -text | less
```

Confirm:

- `CA:TRUE, pathlen:0`
- Root CA is the issuer.
- Both Root CA AIA URLs appear.
- Both Root CRL URLs appear.
- Key Usage is limited to certificate and CRL signing.

### 8.6 Create the initial Issuing CA CRL

```bash
openssl ca \
  -config "$PKI_HOME/issuing/openssl.cnf" \
  -gencrl \
  -out "$PKI_HOME/issuing/crl/issuing-ca.crl.pem"

chmod 444 "$PKI_HOME/issuing/crl/issuing-ca.crl.pem"
```

At this point, shut down access to the Root private key. Ideally move the complete `root` directory to encrypted removable media, retain two encrypted offline backups, and keep only the public Root certificate and CRL on the operational system.

---

## 9. Generate the Corporate Secretary credential

### 9.1 Create the Secretary request configuration

```bash
cat > "$PKI_HOME/officers/secretary/secretary-req.cnf" <<'EOF'
[ req ]
default_bits       = 3072
default_md         = sha256
string_mask        = utf8only
prompt             = no
distinguished_name = secretary_dn

[ secretary_dn ]
C            = $ENV::PKI_COUNTRY
ST           = $ENV::PKI_STATE
L            = $ENV::PKI_LOCALITY
O            = $ENV::PKI_ORG
OU           = Corporate Secretary
CN           = $ENV::PKI_SECRETARY_NAME
emailAddress = $ENV::PKI_SECRETARY_EMAIL
EOF

chmod 600 "$PKI_HOME/officers/secretary/secretary-req.cnf"
```

### 9.2 Generate the Secretary private key

```bash
openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:3072 \
  -aes-256-cbc \
  -out "$PKI_HOME/officers/secretary/private/secretary.key.pem"

chmod 400 "$PKI_HOME/officers/secretary/private/secretary.key.pem"
```

Use a unique high-entropy passphrase. This private key is the actual signing authority; possession of the PKCS#12 file and its password may permit another person to sign as the Secretary.

### 9.3 Create and inspect the CSR

```bash
openssl req \
  -config "$PKI_HOME/officers/secretary/secretary-req.cnf" \
  -new -sha256 \
  -key "$PKI_HOME/officers/secretary/private/secretary.key.pem" \
  -out "$PKI_HOME/officers/secretary/csr/secretary.csr.pem"

openssl req \
  -in "$PKI_HOME/officers/secretary/csr/secretary.csr.pem" \
  -noout -subject -verify -text | less
```

### 9.4 Issue the Secretary certificate

```bash
openssl ca \
  -config "$PKI_HOME/issuing/openssl.cnf" \
  -extensions officer_document_signing \
  -days 730 \
  -notext \
  -md sha256 \
  -in "$PKI_HOME/officers/secretary/csr/secretary.csr.pem" \
  -out "$PKI_HOME/officers/secretary/certs/secretary.cert.pem"

chmod 444 "$PKI_HOME/officers/secretary/certs/secretary.cert.pem"
```

### 9.5 Verify the Secretary certificate and chain

```bash
openssl verify \
  -CAfile "$PKI_HOME/root/certs/root-ca.cert.pem" \
  -untrusted "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
  -crl_check_all \
  -CRLfile <(cat \
      "$PKI_HOME/root/crl/root-ca.crl.pem" \
      "$PKI_HOME/issuing/crl/issuing-ca.crl.pem") \
  "$PKI_HOME/officers/secretary/certs/secretary.cert.pem"
```

If your shell or OpenSSL build does not accept process substitution for `-CRLfile`, create a temporary combined CRL file:

```bash
cat \
  "$PKI_HOME/root/crl/root-ca.crl.pem" \
  "$PKI_HOME/issuing/crl/issuing-ca.crl.pem" \
  > "$PKI_HOME/issuing/crl/all-ca.crls.pem"

openssl verify \
  -CAfile "$PKI_HOME/root/certs/root-ca.cert.pem" \
  -untrusted "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
  -crl_check_all \
  -CRLfile "$PKI_HOME/issuing/crl/all-ca.crls.pem" \
  "$PKI_HOME/officers/secretary/certs/secretary.cert.pem"
```

Expected result:

```text
.../secretary.cert.pem: OK
```

### 9.6 Inspect both publication locations

```bash
openssl x509 \
  -in "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
  -noout -text | sed -n \
  '/Authority Information Access/,+8p; /CRL Distribution Points/,+12p'
```

Confirm that all four URLs appear:

```text
http://pki.ourdomain.org/ca/document-signing-ca.cer
http://pki.otherdomain.org/ca/document-signing-ca.cer
http://pki.ourdomain.org/crl/document-signing-ca.crl
http://pki.otherdomain.org/crl/document-signing-ca.crl
```

These URLs are permanently encoded in this certificate. LibreOffice does not add or alter them during PDF signing.

---

## 10. Export the Secretary credential for Windows and LibreOffice

Windows and LibreOffice can use a PKCS#12 file containing:

- Secretary private key
- Secretary certificate
- Issuing CA certificate
- Root CA certificate

Create it:

```bash
openssl pkcs12 -export \
  -out "$PKI_HOME/officers/secretary/export/secretary-signing.p12" \
  -inkey "$PKI_HOME/officers/secretary/private/secretary.key.pem" \
  -in "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
  -certfile "$PKI_HOME/issuing/certs/ca-chain.cert.pem" \
  -name "$PKI_SECRETARY_NAME - Corporate Secretary Document Signing"

chmod 400 "$PKI_HOME/officers/secretary/export/secretary-signing.p12"
```

Use a separate, strong export password. Do not email the `.p12` file or place it in Nextcloud. Transfer it directly by encrypted removable media or an authenticated encrypted channel, then securely remove temporary copies.

Inspect the package without printing private-key material:

```bash
openssl pkcs12 \
  -in "$PKI_HOME/officers/secretary/export/secretary-signing.p12" \
  -info -noout
```

### Optional: create a public-only chain package

```bash
cat \
  "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
  "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
  "$PKI_HOME/root/certs/root-ca.cert.pem" \
  > "$PKI_HOME/officers/secretary/certs/secretary-full-chain.pem"

chmod 444 "$PKI_HOME/officers/secretary/certs/secretary-full-chain.pem"
```

---

## 11. Build the public `pki` folder

Only public information belongs here. Never copy `.key`, `.p12`, password, CA database, or CSR files into this directory.

### 11.1 Convert certificates and CRLs to browser-friendly DER format

```bash
openssl x509 \
  -in "$PKI_HOME/root/certs/root-ca.cert.pem" \
  -outform DER \
  -out "$PKI_HOME/publication/ca/root-ca.cer"

openssl x509 \
  -in "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
  -outform DER \
  -out "$PKI_HOME/publication/ca/document-signing-ca.cer"

openssl x509 \
  -in "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
  -outform DER \
  -out "$PKI_HOME/publication/certs/corporate-secretary.cer"

openssl crl \
  -in "$PKI_HOME/root/crl/root-ca.crl.pem" \
  -outform DER \
  -out "$PKI_HOME/publication/crl/root-ca.crl"

openssl crl \
  -in "$PKI_HOME/issuing/crl/issuing-ca.crl.pem" \
  -outform DER \
  -out "$PKI_HOME/publication/crl/document-signing-ca.crl"
```

Also publish PEM copies for administrators:

```bash
cp "$PKI_HOME/root/certs/root-ca.cert.pem" \
   "$PKI_HOME/publication/ca/root-ca.pem"

cp "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
   "$PKI_HOME/publication/ca/document-signing-ca.pem"

cp "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
   "$PKI_HOME/publication/certs/corporate-secretary.pem"
```

### 11.2 Generate fingerprints and certificate summaries

```bash
{
  echo "ROOT CA"
  openssl x509 -in "$PKI_HOME/root/certs/root-ca.cert.pem" \
    -noout -subject -issuer -serial -dates -fingerprint -sha256
  echo
  echo "DOCUMENT SIGNING CA"
  openssl x509 -in "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
    -noout -subject -issuer -serial -dates -fingerprint -sha256
  echo
  echo "CORPORATE SECRETARY"
  openssl x509 -in "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
    -noout -subject -issuer -serial -dates -fingerprint -sha256
} > "$PKI_HOME/publication/fingerprints.txt"

chmod 644 "$PKI_HOME/publication/fingerprints.txt"
```

Generate checksums for every published file:

```bash
cd "$PKI_HOME/publication"
find . -type f ! -name SHA256SUMS -print0 \
  | sort -z \
  | xargs -0 sha256sum \
  > SHA256SUMS
```

### 11.3 Create a Certificate Practice Statement

Create `$PKI_HOME/publication/policy/cps.html`:

```bash
cat > "$PKI_HOME/publication/policy/cps.html" <<EOF
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>$PKI_ORG Certificate Practice Statement</title></head>
<body>
<h1>$PKI_ORG Certificate Practice Statement</h1>
<p>This private organizational PKI authenticates authorized officers who digitally sign official organizational documents.</p>
<ul>
<li>The Root CA is maintained offline.</li>
<li>The Document Signing CA issues credentials only after organizational authorization and identity verification.</li>
<li>Private signing keys must remain under the named officer's control.</li>
<li>A credential is revoked after reported compromise, loss, departure from office, or withdrawal of signing authority.</li>
<li>Current revocation lists and public certificates are published at both $PKI_PRIMARY_HOST and $PKI_BACKUP_HOST.</li>
<li>External reliance is subject to recipient policy; this private CA is not automatically trusted by public PDF software.</li>
</ul>
<p>PKI contact: $PKI_SECRETARY_EMAIL</p>
</body>
</html>
EOF
```

Have the Board formally approve a fuller CPS before using the PKI for high-consequence documents. At minimum, the approved policy should specify authorization, identity verification, key custody, revocation, renewal, backup, record retention, and reliance limitations.

### 11.4 Create the public status page

First create a small helper function to extract display data:

```bash
ROOT_FP=$(openssl x509 -in "$PKI_HOME/root/certs/root-ca.cert.pem" \
  -noout -fingerprint -sha256 | cut -d= -f2-)
ISSUING_FP=$(openssl x509 -in "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
  -noout -fingerprint -sha256 | cut -d= -f2-)
SECRETARY_FP=$(openssl x509 -in "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
  -noout -fingerprint -sha256 | cut -d= -f2-)
SECRETARY_SERIAL=$(openssl x509 -in "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
  -noout -serial | cut -d= -f2-)
SECRETARY_DATES=$(openssl x509 -in "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
  -noout -dates | tr '\n' ' ')
```

Then create `index.html`:

```bash
cat > "$PKI_HOME/publication/index.html" <<EOF
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>$PKI_ORG Public Key Infrastructure</title>
<style>
body{max-width:920px;margin:2rem auto;padding:0 1rem;font:16px/1.5 system-ui,sans-serif}
code{overflow-wrap:anywhere} table{border-collapse:collapse;width:100%}
th,td{border:1px solid #aaa;padding:.55rem;text-align:left;vertical-align:top}
.valid{font-weight:700} .warning{padding:1rem;border:2px solid #a66}
</style>
</head>
<body>
<h1>$PKI_ORG Public Key Infrastructure</h1>
<p>This page publishes the certificates used to verify official digitally signed organizational documents.</p>
<div class="warning"><strong>Trust notice:</strong> This is a private organizational CA. A valid signature proves document integrity and use of the corresponding private key. Recipients must independently establish trust in the Root CA and the signer's organizational authority.</div>
<h2>Root CA</h2>
<p><a href="ca/root-ca.cer">Download DER certificate</a> | <a href="ca/root-ca.pem">Download PEM certificate</a></p>
<p><strong>SHA-256 fingerprint:</strong><br><code>$ROOT_FP</code></p>
<h2>Document Signing Issuing CA</h2>
<p><a href="ca/document-signing-ca.cer">Download DER certificate</a> | <a href="ca/document-signing-ca.pem">Download PEM certificate</a></p>
<p><strong>SHA-256 fingerprint:</strong><br><code>$ISSUING_FP</code></p>
<h2>Authorized signer</h2>
<table>
<tr><th>Name</th><td>$PKI_SECRETARY_NAME</td></tr>
<tr><th>Role</th><td>Corporate Secretary</td></tr>
<tr><th>Certificate</th><td><a href="certs/corporate-secretary.cer">DER</a> | <a href="certs/corporate-secretary.pem">PEM</a></td></tr>
<tr><th>Serial</th><td><code>$SECRETARY_SERIAL</code></td></tr>
<tr><th>Validity</th><td>$SECRETARY_DATES</td></tr>
<tr><th>Status</th><td class="valid">Valid unless listed as revoked in the current CRL</td></tr>
<tr><th>SHA-256 fingerprint</th><td><code>$SECRETARY_FP</code></td></tr>
</table>
<h2>Revocation information</h2>
<ul>
<li><a href="crl/root-ca.crl">Root CA CRL</a></li>
<li><a href="crl/document-signing-ca.crl">Document Signing CA CRL</a></li>
</ul>
<h2>Policy and verification data</h2>
<ul>
<li><a href="policy/cps.html">Certificate Practice Statement</a></li>
<li><a href="fingerprints.txt">Certificate fingerprints</a></li>
<li><a href="SHA256SUMS">Published-file checksums</a></li>
</ul>
<p>The same PKI repository is intended to be available at both <code>pki.ourdomain.org</code> and <code>pki.otherdomain.org</code>.</p>
</body>
</html>
EOF
```

### 11.5 Review the tree

```bash
cd "$PKI_HOME/publication"
tree
```

Expected structure:

```text
publication/
├── SHA256SUMS
├── fingerprints.txt
├── index.html
├── ca/
│   ├── document-signing-ca.cer
│   ├── document-signing-ca.pem
│   ├── root-ca.cer
│   └── root-ca.pem
├── certs/
│   ├── corporate-secretary.cer
│   └── corporate-secretary.pem
├── crl/
│   ├── document-signing-ca.crl
│   └── root-ca.crl
└── policy/
    └── cps.html
```

---

## 12. Publish identically at both hosts

The exact deployment method depends on the administrators' hosting platform. Give them the complete `publication` directory and require that its contents appear at the web root of both hosts.

### Example using `rsync` over SSH

```bash
rsync -av --delete \
  "$PKI_HOME/publication/" \
  webadmin@pki.ourdomain.org:/var/www/pki/

rsync -av --delete \
  "$PKI_HOME/publication/" \
  webadmin@pki.otherdomain.org:/var/www/pki/
```

Do not use `--delete` until the web administrators confirm that `/var/www/pki/` is dedicated exclusively to this repository.

### Recommended MIME types

Ask the web administrators to serve:

```text
.cer  application/pkix-cert
.crl  application/pkix-crl
.pem  application/x-pem-file
```

### Verify both hosts

```bash
for host in pki.ourdomain.org pki.otherdomain.org; do
  echo "=== $host ==="
  curl --fail --silent --show-error \
    "http://$host/ca/root-ca.cer" \
    -o "/tmp/$host-root-ca.cer"

  curl --fail --silent --show-error \
    "http://$host/ca/document-signing-ca.cer" \
    -o "/tmp/$host-document-signing-ca.cer"

  curl --fail --silent --show-error \
    "http://$host/crl/document-signing-ca.crl" \
    -o "/tmp/$host-document-signing-ca.crl"
done

sha256sum /tmp/pki.ourdomain.org-* /tmp/pki.otherdomain.org-*
```

For each corresponding pair, hashes must match.

Inspect downloaded objects:

```bash
openssl x509 -inform DER \
  -in /tmp/pki.ourdomain.org-document-signing-ca.cer \
  -noout -subject -issuer -fingerprint -sha256

openssl crl -inform DER \
  -in /tmp/pki.ourdomain.org-document-signing-ca.crl \
  -noout -issuer -lastupdate -nextupdate -crlnumber
```

### Operational requirement

Do not issue production officer certificates containing these URLs until both hosts are either operational or you consciously accept that one embedded location will initially fail. Once a certificate is issued, its AIA and CRL URLs cannot be changed without issuing a replacement certificate.

---

## 13. Import the credential into Windows

### 13.1 Transfer the PKCS#12 package

Transfer only:

```text
secretary-signing.p12
```

Optionally also transfer the public Root certificate separately:

```text
root-ca.cer
```

Delete the transport copy after import and confirmation.

### 13.2 Import the Secretary credential

On Windows:

1. Double-click `secretary-signing.p12`.
2. Choose **Current User** unless the organization has a managed machine-wide certificate policy.
3. Enter the PKCS#12 export password.
4. Select **Mark this key as exportable** only if organizational policy requires Windows-based backup. Prefer leaving it non-exportable after retaining a secured original backup.
5. Allow Windows to select the certificate store automatically, or select **Personal**.
6. Complete the import.

The certificate should appear at:

```text
certmgr.msc → Personal → Certificates
```

### 13.3 Trust the private Root CA on organization-controlled systems

Importing the `.p12` may include the chain, but Windows should not silently trust a private Root CA merely because it appeared in a personal PKCS#12 package. Install the Root certificate deliberately:

1. Open `root-ca.cer`.
2. Confirm its SHA-256 fingerprint against the official fingerprint through an independent channel.
3. Select **Install Certificate**.
4. Choose **Current User**.
5. Select **Place all certificates in the following store**.
6. Choose **Trusted Root Certification Authorities**.
7. Accept the private-CA trust warning only after verifying the fingerprint.

External recipients must make their own trust decision. Do not instruct a bank employee to install a Root CA unless the bank's security policy permits it.

### 13.4 Inspect from PowerShell

```powershell
Get-ChildItem Cert:\CurrentUser\My |
  Where-Object { $_.Subject -like "*Corporate Secretary*" } |
  Format-List Subject,Issuer,SerialNumber,Thumbprint,NotBefore,NotAfter,HasPrivateKey
```

The result must show `HasPrivateKey : True`.

---

## 14. Sign a PDF with LibreOffice on Windows

### 14.1 Important relationship between LibreOffice and the two URLs

LibreOffice does **not** ask for the AIA or CRL publication URLs while signing. Both primary and backup locations were inserted into the Secretary certificate by the Issuing CA in Section 9. LibreOffice selects that certificate and embeds signing information in the PDF. Therefore:

- Verify the four URLs in the certificate before importing it.
- Keep both web repositories current throughout the certificate's lifetime and for as long as signed records may need validation.
- Renewing or replacing the certificate is required to change the URLs.

### 14.2 Configure an optional trusted timestamp authority

A timestamp helps establish when the signature existed and can support validation after the signer certificate expires or is later revoked, depending on validator and revocation policy.

In LibreOffice:

1. Open **Tools → Options → LibreOffice → Security → TSAs**.
2. Add an RFC 3161 timestamp authority supplied by your public certificate provider or another organization-approved TSA.
3. Do not assume an unauthenticated free TSA will remain available permanently. Document the TSA operator, URL, certificate chain, terms, and test results.

A private organizational CA does not itself provide a trusted timestamp merely by issuing certificates. Running a defensible TSA is a separate project.

### 14.3 Sign during PDF export

1. Open the finalized Writer document.
2. Save the editable source in its canonical format.
3. Choose **File → Export As → Export as PDF**.
4. Select the desired PDF/A version under the general PDF options if archival conformance is required.
5. Open the **Digital Signatures** tab.
6. Click **Select** and choose the Corporate Secretary certificate.
7. Confirm that the issuer is the organization's Document Signing CA and that the certificate is not expired.
8. Enter a reason such as `Official corporate certification`.
9. Enter location and contact information if organizational policy calls for them.
10. Select the approved TSA, if configured.
11. Export the PDF.
12. Enter the private-key password or Windows credential prompt if requested.

### 14.4 Sign an already-created PDF

LibreOffice also supports:

```text
File → Digital Signatures → Sign Existing PDF
```

The file opens read-only in LibreOffice Draw. Add the X.509 signature and save the signed PDF under a new filename. Preserve the unsigned final PDF separately if the records policy requires it.

### 14.5 Suggested filenames

```text
2026-07-30-bank-incumbency-certificate-unsigned.pdf
2026-07-30-bank-incumbency-certificate-signed.pdf
```

Never overwrite the signed record with a later edited copy.

---

## 15. Validate the signed PDF

### 15.1 Independent PDF validation

Open the signed PDF in at least one independent validator, preferably Adobe Acrobat Reader:

- Confirm that the document has not changed since signing.
- Inspect the signer certificate.
- Confirm the signer certificate chains to the organizational Root after trust is installed.
- Confirm the expected certificate serial number and SHA-256 fingerprint.
- Confirm timestamp status, if used.
- Confirm revocation checking can retrieve a CRL from at least one embedded URL.

A private CA may initially display an unknown or untrusted signer warning. After deliberate installation of the Root CA, a correctly configured system should validate the chain, subject to application-specific policy.

### 15.2 Verify the public endpoints from Ubuntu

```bash
for url in \
  http://pki.ourdomain.org/ca/document-signing-ca.cer \
  http://pki.otherdomain.org/ca/document-signing-ca.cer \
  http://pki.ourdomain.org/crl/document-signing-ca.crl \
  http://pki.otherdomain.org/crl/document-signing-ca.crl
do
  curl --fail --head "$url"
done
```

### 15.3 Record the issuance

For every important signed document, record:

- Document filename and SHA-256 hash
- Date signed
- Signer certificate serial number
- Signer certificate SHA-256 fingerprint
- Timestamp authority and timestamp, if any
- Authorizing resolution or source of signing authority
- Recipient and transmission method

Generate a document hash on Ubuntu or WSL:

```bash
sha256sum signed-document.pdf
```

On Windows PowerShell:

```powershell
Get-FileHash .\signed-document.pdf -Algorithm SHA256
```

---

## 16. Refresh and publish CRLs

The Issuing CA CRL is configured for 30 days. Generate and publish a new CRL well before expiration—recommended every 14 days and immediately after any revocation.

```bash
source "$HOME/org-pki/pki-environment.sh"
umask 077

openssl ca \
  -config "$PKI_HOME/issuing/openssl.cnf" \
  -gencrl \
  -out "$PKI_HOME/issuing/crl/issuing-ca.crl.pem"

openssl crl \
  -in "$PKI_HOME/issuing/crl/issuing-ca.crl.pem" \
  -outform DER \
  -out "$PKI_HOME/publication/crl/document-signing-ca.crl"

openssl crl \
  -in "$PKI_HOME/issuing/crl/issuing-ca.crl.pem" \
  -noout -issuer -lastupdate -nextupdate -crlnumber

cd "$PKI_HOME/publication"
find . -type f ! -name SHA256SUMS -print0 \
  | sort -z \
  | xargs -0 sha256sum \
  > SHA256SUMS
```

Republish to both hosts and confirm identical hashes.

The Root CRL is configured for 180 days. Refresh it on an offline schedule even when it contains no revoked certificates, and immediately if the Issuing CA is revoked.

---

## 17. Revoke a Secretary certificate

Revoke promptly if the private key is lost, disclosed, copied without authorization, or if the signer leaves office or loses signing authority.

### 17.1 Revoke in the Issuing CA database

```bash
openssl ca \
  -config "$PKI_HOME/issuing/openssl.cnf" \
  -revoke "$PKI_HOME/officers/secretary/certs/secretary.cert.pem" \
  -crl_reason cessationOfOperation
```

Common reason codes include:

```text
keyCompromise
affiliationChanged
superseded
cessationOfOperation
certificateHold
```

Use `keyCompromise` when unauthorized use may have occurred. Record the exact factual reason in the internal operations log.

### 17.2 Generate and publish a new CRL immediately

```bash
openssl ca \
  -config "$PKI_HOME/issuing/openssl.cnf" \
  -gencrl \
  -out "$PKI_HOME/issuing/crl/issuing-ca.crl.pem"

openssl crl \
  -in "$PKI_HOME/issuing/crl/issuing-ca.crl.pem" \
  -outform DER \
  -out "$PKI_HOME/publication/crl/document-signing-ca.crl"
```

Republish the entire public tree to both hosts. Update the human-readable status page to show the certificate as revoked, including the effective date and reason category when appropriate.

### 17.3 Confirm the revocation appears

```bash
openssl crl \
  -in "$PKI_HOME/issuing/crl/issuing-ca.crl.pem" \
  -noout -text | less
```

---

## 18. Renew or replace the Secretary credential

Issue a replacement at least 30–60 days before expiration.

### New key versus reused key

Prefer generating a new key for each normal renewal. Reusing a key preserves continuity but extends exposure if the old key was copied or weakly protected.

For a new Secretary, always generate a new keypair and issue a certificate in the new officer's exact name. Do not transfer the predecessor's private key.

### Publication history

Keep expired and revoked public certificates in a historical area, for example:

```text
certs/archive/2026-corporate-secretary-serial-2000.cer
```

Do not delete certificates needed to validate historical signatures. Clearly label current, expired, and revoked credentials on the status page.

---

## 19. Backups and disaster recovery

### 19.1 Root CA backup set

Back up the entire Root CA directory, including:

- `private/root-ca.key.pem`
- `certs/root-ca.cert.pem`
- `openssl.cnf`
- `index.txt` and `index.txt.attr`
- `serial` and `crlnumber`
- `newcerts/`
- CRLs
- operations log

Maintain at least two encrypted offline copies in separate secure locations. Test restoration without exposing the production private key.

### 19.2 Issuing CA backup set

Back up the complete Issuing CA directory after every issuance, revocation, and CRL generation. The database state is essential; copying only the private key is not a complete CA backup.

### 19.3 Secretary backup set

Maintain one secured offline copy of:

- Original encrypted private key
- Certificate and chain
- PKCS#12 package
- PKCS#12 password recovery record

Do not routinely synchronize the signing credential across multiple computers. Fewer copies mean a smaller compromise surface.

### 19.4 Recovery test

At least annually:

1. Restore onto an isolated Ubuntu system.
2. Verify file permissions.
3. Verify the Root and Issuing private-key passphrases.
4. Generate a test CSR and issue a short-lived test certificate.
5. Generate test CRLs.
6. Confirm the production databases were not modified by the test; use a copied recovery set only.
7. Destroy the isolated test environment securely.

---

## 20. Security checklist

Before production use, confirm:

- [ ] The Board or authorized officer approved the PKI policy and signing authority.
- [ ] Root private key is encrypted and offline.
- [ ] Issuing private key is encrypted and access-controlled.
- [ ] Secretary key is encrypted and has a documented custodian.
- [ ] No private key appears under `publication/`.
- [ ] Root Basic Constraints are `CA:TRUE, pathlen:1`.
- [ ] Issuing CA Basic Constraints are `CA:TRUE, pathlen:0`.
- [ ] Secretary Basic Constraints are `CA:FALSE`.
- [ ] Secretary Key Usage is limited to digital signature/non-repudiation (content commitment).
- [ ] Both AIA URLs are embedded in Issuing and Secretary certificates as appropriate.
- [ ] Both CRL URLs are embedded in all applicable certificates.
- [ ] Both hosts publish identical certificate and CRL bytes.
- [ ] CRLs are refreshed before `nextUpdate`.
- [ ] PKCS#12 file was transferred securely and removed from transport media where appropriate.
- [ ] LibreOffice selects the correct certificate.
- [ ] A test PDF validates independently.
- [ ] The Root fingerprint is published and distributed through an independent channel.
- [ ] A revocation and officer-transition procedure is documented.

---

## 21. Troubleshooting

### OpenSSL reports that environment variables are missing

Reload them:

```bash
source "$HOME/org-pki/pki-environment.sh"
```

Confirm:

```bash
printf '%s\n' "$PKI_HOME" "$PKI_ORG" "$PKI_PRIMARY_HOST" "$PKI_BACKUP_HOST"
```

### `openssl ca` cannot find its database

Check that these files exist:

```bash
ls -l "$PKI_HOME/issuing/index.txt" \
      "$PKI_HOME/issuing/serial" \
      "$PKI_HOME/issuing/crlnumber"
```

### LibreOffice does not show the certificate

Confirm in Windows that:

- It is under Current User → Personal → Certificates.
- `HasPrivateKey` is true.
- The certificate has not expired.
- The private key was imported successfully.
- LibreOffice was restarted after certificate import.

### PDF validates cryptographically but signer is untrusted

This is expected until the recipient deliberately trusts the private Root CA. Publication of the Root certificate does not automatically install trust.

### Revocation status is unknown

Check:

- Both CRL URLs are reachable over HTTP.
- The CRL has not passed `nextUpdate`.
- MIME type and web-server permissions allow download.
- The CRL is DER encoded at the `.crl` URL.
- The validator permits network revocation checking.

### One publication host is down

Restore it, but do not reissue certificates solely because one alternate location is temporarily unavailable. Ensure the other host contains a current CRL. Some validators may not attempt every listed URL, so extended outages still reduce reliability.

---

## 22. Routine operating schedule

| Frequency | Task |
|---|---|
| Every signature | Validate PDF; record hash, certificate serial, authority, recipient |
| Every 14 days | Generate and publish Issuing CA CRL |
| Every 90 days | Confirm both hosts match and all URLs work |
| Every 180 days or sooner | Refresh Root CA CRL |
| Annually | Test recovery; review authorized signers and PKI policy |
| 60 days before expiration | Begin signer-certificate renewal |
| Immediately | Revoke after compromise, loss of authority, or officer departure |

Automate reminders, but keep actual CA signing and revocation operations deliberate and logged.

---

## 23. Command summary

### Verify a chain

```bash
openssl verify \
  -CAfile "$PKI_HOME/root/certs/root-ca.cert.pem" \
  -untrusted "$PKI_HOME/issuing/certs/issuing-ca.cert.pem" \
  "$PKI_HOME/officers/secretary/certs/secretary.cert.pem"
```

### Show certificate details

```bash
openssl x509 -in certificate.pem -noout -text
```

### Show SHA-256 fingerprint

```bash
openssl x509 -in certificate.pem -noout -fingerprint -sha256
```

### Show CRL validity

```bash
openssl crl -in crl.pem -noout -issuer -lastupdate -nextupdate -crlnumber
```

### Generate a new Issuing CA CRL

```bash
openssl ca -config "$PKI_HOME/issuing/openssl.cnf" \
  -gencrl -out "$PKI_HOME/issuing/crl/issuing-ca.crl.pem"
```

### Export PKCS#12

```bash
openssl pkcs12 -export \
  -out credential.p12 \
  -inkey private-key.pem \
  -in signer-certificate.pem \
  -certfile ca-chain.pem \
  -name "Corporate Secretary Document Signing"
```

---

## 24. Technical references

- OpenSSL `req`: <https://docs.openssl.org/3.5/man1/openssl-req/>
- OpenSSL `ca`: <https://docs.openssl.org/3.0/man1/openssl-ca/>
- OpenSSL `x509`: <https://docs.openssl.org/3.5/man1/openssl-x509/>
- OpenSSL certificate-extension configuration: <https://docs.openssl.org/3.5/man5/x509v3_config/>
- OpenSSL `pkcs12`: <https://docs.openssl.org/3.5/man1/openssl-pkcs12/>
- RFC 5280, Internet X.509 PKI certificate and CRL profile: <https://datatracker.ietf.org/doc/html/rfc5280>
- LibreOffice PDF export digital signatures: <https://help.libreoffice.org/latest/en-US/text/shared/01/ref_pdf_export_digital_signature.html>
- LibreOffice signing an existing PDF: <https://help.libreoffice.org/latest/en-US/text/shared/01/signexistingpdf.html>
- LibreOffice timestamp authorities: <https://help.libreoffice.org/latest/en-US/text/shared/01/timestampauth.html>

---

## 25. Final cautions

This manual creates a technically functional private PKI. It does not by itself determine whether a particular bank, regulator, court, insurer, or other recipient will accept the resulting signature. Confirm recipient requirements before relying on it as a substitute for a wet signature, notarization, corporate seal, certified resolution, or publicly trusted AATL credential.

Do not state that a private-CA signature proves personal action beyond what the controls support. It proves that the corresponding private key produced the signature and that the signed bytes have not changed. Identity, authority, intent, and non-repudiation depend on certificate issuance procedures, key custody, timestamps, audit records, revocation practices, and applicable law.
