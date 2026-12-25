from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import (
    AuthorityInformationAccessOID,
    ExtensionOID,
    NameOID,
)

ANY_POLICY_OID = x509.ObjectIdentifier("2.5.29.32.0")


class CryptoOperationError(ValueError):
    """A deliberately sanitized error for secret-bearing cryptographic input."""


@dataclass(frozen=True, slots=True)
class PKIIdentity:
    country: str
    state_or_province: str
    locality: str
    organization: str
    root_common_name: str
    issuing_common_name: str
    contact_email: str
    primary_host: str
    backup_host: str = ""

    @property
    def publication_hosts(self) -> tuple[str, ...]:
        return (self.primary_host, self.backup_host) if self.backup_host else (self.primary_host,)

    def _urls(self, path: str) -> tuple[str, ...]:
        return tuple(f"http://{host}/{path}" for host in self.publication_hosts)

    @property
    def root_crl_urls(self) -> tuple[str, ...]:
        return self._urls("crl/root-ca.crl")

    @property
    def issuing_crl_urls(self) -> tuple[str, ...]:
        return self._urls("crl/document-signing-ca.crl")

    @property
    def root_aia_urls(self) -> tuple[str, ...]:
        return self._urls("ca/root-ca.cer")

    @property
    def issuing_aia_urls(self) -> tuple[str, ...]:
        return self._urls("ca/document-signing-ca.cer")

    @property
    def cps_urls(self) -> tuple[str, ...]:
        return self._urls("policy/cps.html")


@dataclass(frozen=True, slots=True)
class SignerIdentity:
    common_name: str
    email: str
    organizational_unit: str
    signer_role: str


@dataclass(slots=True)
class InitialPKI:
    root_private_key_pem: bytearray
    issuing_private_key_pem: bytearray
    root_certificate: x509.Certificate
    issuing_certificate: x509.Certificate
    root_crl: x509.CertificateRevocationList
    issuing_crl: x509.CertificateRevocationList


@dataclass(slots=True)
class IssuedSigner:
    private_key_pem: bytearray
    certificate: x509.Certificate
    pkcs12_bytes: bytearray | None


def utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def wipe(buffer: bytearray | None) -> None:
    if buffer is None:
        return
    for index in range(len(buffer)):
        buffer[index] = 0


def generate_initial_pki(
    identity: PKIIdentity,
    *,
    root_passphrase: bytearray,
    issuing_passphrase: bytearray,
    now: datetime | None = None,
    root_key_size: int = 4096,
    issuing_key_size: int = 4096,
) -> InitialPKI:
    _require_passphrase(root_passphrase, "Root CA")
    _require_passphrase(issuing_passphrase, "Issuing CA")
    _require_rsa_key_size(root_key_size, "Root CA")
    _require_rsa_key_size(issuing_key_size, "Issuing CA")
    now = now or utc_now()
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=root_key_size)
    issuing_key = rsa.generate_private_key(public_exponent=65537, key_size=issuing_key_size)

    root_subject = _ca_name(identity, identity.root_common_name)
    root_builder = (
        x509.CertificateBuilder()
        .subject_name(root_subject)
        .issuer_name(root_subject)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=5475))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(_crl_distribution_points(identity.root_crl_urls), False)
        .add_extension(_certificate_policies(identity.cps_urls), False)
    )
    root_cert = root_builder.sign(root_key, hashes.SHA256())

    issuing_subject = _ca_name(identity, identity.issuing_common_name)
    issuing_builder = (
        x509.CertificateBuilder()
        .subject_name(issuing_subject)
        .issuer_name(root_cert.subject)
        .public_key(issuing_key.public_key())
        .serial_number(0x1000)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2557))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(issuing_key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(_authority_information_access(identity.root_aia_urls), False)
        .add_extension(_crl_distribution_points(identity.root_crl_urls), False)
        .add_extension(_certificate_policies(identity.cps_urls), False)
    )
    issuing_cert = issuing_builder.sign(root_key, hashes.SHA256())

    root_crl = create_crl(
        root_cert,
        root_key,
        [],
        crl_number=0x1000,
        validity_days=180,
        now=now,
    )
    issuing_crl = create_crl(
        issuing_cert,
        issuing_key,
        [],
        crl_number=0x2000,
        validity_days=30,
        now=now,
    )
    return InitialPKI(
        root_private_key_pem=_serialize_encrypted_key(root_key, root_passphrase),
        issuing_private_key_pem=_serialize_encrypted_key(issuing_key, issuing_passphrase),
        root_certificate=root_cert,
        issuing_certificate=issuing_cert,
        root_crl=root_crl,
        issuing_crl=issuing_crl,
    )


def issue_signer_certificate(
    pki_identity: PKIIdentity,
    signer_identity: SignerIdentity,
    *,
    issuing_certificate: x509.Certificate,
    issuing_private_key: rsa.RSAPrivateKey,
    serial_number: int,
    validity_days: int,
    output_passphrase: bytearray,
    pkcs12_passphrase: bytearray | None = None,
    root_certificate: x509.Certificate | None = None,
    existing_private_key: rsa.RSAPrivateKey | None = None,
    now: datetime | None = None,
    signer_key_size: int = 3072,
) -> IssuedSigner:
    _require_passphrase(output_passphrase, "signer")
    if validity_days < 1 or validity_days > 1095:
        raise CryptoOperationError("signer validity must be between 1 and 1095 days")
    _require_rsa_key_size(signer_key_size, "signer")
    now = now or utc_now()
    if (
        not issuing_certificate.not_valid_before_utc
        <= now
        <= issuing_certificate.not_valid_after_utc
    ):
        raise CryptoOperationError("Issuing CA is not currently valid")
    if root_certificate is not None:
        if not root_certificate.not_valid_before_utc <= now <= root_certificate.not_valid_after_utc:
            raise CryptoOperationError("Root CA is not currently valid")
        if not certificate_signature_valid(issuing_certificate, root_certificate):
            raise CryptoOperationError("Issuing CA chain verification failed")
    signer_key = existing_private_key or rsa.generate_private_key(
        public_exponent=65537, key_size=signer_key_size
    )
    if existing_private_key is not None:
        _require_rsa_key_size(existing_private_key.key_size, "reused signer key")
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, pki_identity.country),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, pki_identity.state_or_province),
            x509.NameAttribute(NameOID.LOCALITY_NAME, pki_identity.locality),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, pki_identity.organization),
            x509.NameAttribute(
                NameOID.ORGANIZATIONAL_UNIT_NAME, signer_identity.organizational_unit
            ),
            x509.NameAttribute(NameOID.COMMON_NAME, signer_identity.common_name),
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, signer_identity.email),
        ]
    )
    not_after = now + timedelta(days=validity_days)
    if not_after > issuing_certificate.not_valid_after_utc:
        raise CryptoOperationError("signer validity exceeds Issuing CA validity")
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuing_certificate.subject)
        .public_key(signer_key.public_key())
        .serial_number(serial_number)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(signer_key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuing_private_key.public_key()),
            False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(_authority_information_access(pki_identity.issuing_aia_urls), False)
        .add_extension(_crl_distribution_points(pki_identity.issuing_crl_urls), False)
        .add_extension(_certificate_policies(pki_identity.cps_urls), False)
        .sign(issuing_private_key, hashes.SHA256())
    )
    private_pem = _serialize_encrypted_key(signer_key, output_passphrase)
    pfx_bytes: bytearray | None = None
    if pkcs12_passphrase is not None:
        _require_passphrase(pkcs12_passphrase, "PKCS#12")
        chain = [issuing_certificate]
        if root_certificate is not None:
            chain.append(root_certificate)
        pfx_bytes = bytearray(
            pkcs12.serialize_key_and_certificates(
                signer_identity.common_name.encode("utf-8"),
                signer_key,
                certificate,
                chain,
                serialization.BestAvailableEncryption(bytes(pkcs12_passphrase)),
            )
        )
    return IssuedSigner(
        private_key_pem=private_pem, certificate=certificate, pkcs12_bytes=pfx_bytes
    )


def load_rsa_private_key(pem: bytearray, passphrase: bytearray | None) -> rsa.RSAPrivateKey:
    try:
        key = serialization.load_pem_private_key(
            bytes(pem),
            password=bytes(passphrase) if passphrase else None,
        )
    except (TypeError, ValueError) as exc:
        raise CryptoOperationError("private key or passphrase is invalid") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CryptoOperationError("the supplied private key is not RSA")
    return key


def private_key_matches_certificate(
    private_key: rsa.RSAPrivateKey, certificate: x509.Certificate
) -> bool:
    expected = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    actual = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return actual == expected


def require_matching_private_key(
    private_key: rsa.RSAPrivateKey, certificate: x509.Certificate
) -> None:
    if not private_key_matches_certificate(private_key, certificate):
        raise CryptoOperationError("the supplied key does not match the Issuing CA certificate")


def create_crl(
    issuer_certificate: x509.Certificate,
    issuer_private_key: rsa.RSAPrivateKey,
    revocations: list[tuple[int, datetime, str]],
    *,
    crl_number: int,
    validity_days: int,
    now: datetime | None = None,
) -> x509.CertificateRevocationList:
    now = now or utc_now()
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_certificate.subject)
        .last_update(now)
        .next_update(now + timedelta(days=validity_days))
        .add_extension(x509.CRLNumber(crl_number), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_private_key.public_key()),
            False,
        )
    )
    for serial, revoked_at, reason in revocations:
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(revoked_at)
            .add_extension(x509.CRLReason(revocation_reason(reason)), False)
            .build()
        )
        builder = builder.add_revoked_certificate(revoked)
    return builder.sign(issuer_private_key, hashes.SHA256())


def revocation_reason(value: str) -> x509.ReasonFlags:
    reasons = {
        "unspecified": x509.ReasonFlags.unspecified,
        "keyCompromise": x509.ReasonFlags.key_compromise,
        "affiliationChanged": x509.ReasonFlags.affiliation_changed,
        "superseded": x509.ReasonFlags.superseded,
        "cessationOfOperation": x509.ReasonFlags.cessation_of_operation,
        "certificateHold": x509.ReasonFlags.certificate_hold,
        "privilegeWithdrawn": x509.ReasonFlags.privilege_withdrawn,
    }
    try:
        return reasons[value]
    except KeyError as exc:
        raise CryptoOperationError("unsupported revocation reason") from exc


def certificate_signature_valid(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    public_key = issuer.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        return False
    try:
        public_key.verify(
            child.signature,
            child.tbs_certificate_bytes,
            padding.PKCS1v15(),
            child.signature_hash_algorithm,
        )
        return child.issuer == issuer.subject
    except InvalidSignature:
        return False


def crl_signature_valid(crl: x509.CertificateRevocationList, issuer: x509.Certificate) -> bool:
    public_key = issuer.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        return False
    try:
        public_key.verify(
            crl.signature,
            crl.tbs_certlist_bytes,
            padding.PKCS1v15(),
            crl.signature_hash_algorithm,
        )
        return crl.issuer == issuer.subject
    except InvalidSignature:
        return False


def certificate_record(
    certificate: x509.Certificate,
    *,
    role: str,
    filename_stem: str,
    signer_role: str | None = None,
    supersedes_id: int | None = None,
) -> dict[str, Any]:
    ski = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
    try:
        aki_value = certificate.extensions.get_extension_for_oid(
            ExtensionOID.AUTHORITY_KEY_IDENTIFIER
        ).value.key_identifier
    except x509.ExtensionNotFound:
        aki_value = None
    return {
        "role": role,
        "signer_role": signer_role,
        "common_name": _name_value(certificate.subject, NameOID.COMMON_NAME) or "",
        "email": _name_value(certificate.subject, NameOID.EMAIL_ADDRESS),
        "organization": _name_value(certificate.subject, NameOID.ORGANIZATION_NAME) or "",
        "organizational_unit": _name_value(certificate.subject, NameOID.ORGANIZATIONAL_UNIT_NAME),
        "issuer": certificate.issuer.rfc4514_string(),
        "issuer_fingerprint": None,
        "serial_hex": format(certificate.serial_number, "X"),
        "fingerprint_sha256": colon_hex(certificate.fingerprint(hashes.SHA256())),
        "subject_key_identifier": colon_hex(ski.digest),
        "authority_key_identifier": colon_hex(aki_value) if aki_value else None,
        "not_before": certificate.not_valid_before_utc.isoformat(),
        "not_after": certificate.not_valid_after_utc.isoformat(),
        "certificate_der_b64": base64.b64encode(
            certificate.public_bytes(serialization.Encoding.DER)
        ).decode("ascii"),
        "filename_stem": filename_stem,
        "supersedes_id": supersedes_id,
        "created_at": utc_now().isoformat(),
    }


def certificate_details(certificate: x509.Certificate) -> dict[str, Any]:
    public_key = certificate.public_key()
    basic = certificate.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    usage = certificate.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    ski = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
    try:
        aki = certificate.extensions.get_extension_for_oid(
            ExtensionOID.AUTHORITY_KEY_IDENTIFIER
        ).value.key_identifier
    except x509.ExtensionNotFound:
        aki = None
    subject_emails = [
        attribute.value
        for attribute in certificate.subject.get_attributes_for_oid(NameOID.EMAIL_ADDRESS)
    ]
    details: dict[str, Any] = {
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "serial": format(certificate.serial_number, "X"),
        "fingerprint": colon_hex(certificate.fingerprint(hashes.SHA256())),
        "public_key_algorithm": type(public_key).__name__,
        "public_key_size": getattr(public_key, "key_size", None),
        "signature_algorithm": certificate.signature_algorithm_oid._name,
        "not_before": certificate.not_valid_before_utc.isoformat(),
        "not_after": certificate.not_valid_after_utc.isoformat(),
        "basic_constraints": {"ca": basic.ca, "path_length": basic.path_length},
        "key_usage": _key_usage_names(usage),
        "subject_key_identifier": colon_hex(ski.digest),
        "authority_key_identifier": colon_hex(aki) if aki else None,
        "extended_key_usage": [],
        "aia": [],
        "crl_distribution_points": [],
        "email_fields": subject_emails,
        "subject_alternative_names": [],
    }
    try:
        eku = certificate.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        details["extended_key_usage"] = [oid.dotted_string for oid in eku]
    except x509.ExtensionNotFound:
        pass
    try:
        aia = certificate.extensions.get_extension_for_oid(
            ExtensionOID.AUTHORITY_INFORMATION_ACCESS
        ).value
        details["aia"] = [entry.access_location.value for entry in aia]
    except x509.ExtensionNotFound:
        pass
    try:
        points = certificate.extensions.get_extension_for_oid(
            ExtensionOID.CRL_DISTRIBUTION_POINTS
        ).value
        details["crl_distribution_points"] = [
            name.value for point in points for name in (point.full_name or [])
        ]
    except x509.ExtensionNotFound:
        pass
    try:
        san = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
        details["subject_alternative_names"] = [str(value) for value in san]
        details["email_fields"].extend(san.get_values_for_type(x509.RFC822Name))
    except x509.ExtensionNotFound:
        pass
    return details


def slugify_role(value: str) -> str:
    parts = "".join(char if char.isascii() and char.isalnum() else " " for char in value.lower())
    return "-".join(parts.split())[:48] or "signer"


def pem_to_base64(data: bytes | bytearray) -> str:
    return base64.b64encode(bytes(data)).decode("ascii")


def sharing_signer_keys(state: dict[str, Any], certificate_ids: set[int]) -> set[int]:
    """Compare the actual public keys, independent of names, SKIs and renewal links."""
    if not certificate_ids:
        return set()
    keys = {
        row["id"]: certificate_from_record(row)
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        for row in state["certificates"]
        if row["role"] == "signer"
    }
    selected = {keys[cert_id] for cert_id in certificate_ids}
    return {cert_id for cert_id, key in keys.items() if key in selected}


def compromised_signers(state: dict[str, Any]) -> set[int]:
    # Older stores may have a keyCompromise record for just one of several serials.
    return sharing_signer_keys(
        state,
        {r["certificate_id"] for r in state["revocations"] if r["reason"] == "keyCompromise"},
    )


def certificate_from_record(record: dict[str, Any]) -> x509.Certificate:
    try:
        der = base64.b64decode(record["certificate_der_b64"], validate=True)
        return x509.load_der_x509_certificate(der)
    except (KeyError, ValueError) as exc:
        raise CryptoOperationError("stored certificate encoding is invalid") from exc


def colon_hex(value: bytes) -> str:
    return ":".join(f"{byte:02X}" for byte in value)


def _serialize_encrypted_key(key: rsa.RSAPrivateKey, passphrase: bytearray) -> bytearray:
    return bytearray(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(bytes(passphrase)),
        )
    )


def _require_passphrase(passphrase: bytearray, label: str) -> None:
    if len(passphrase) < 12:
        raise CryptoOperationError(f"{label} passphrase must be at least 12 characters")


def _require_rsa_key_size(key_size: int, label: str) -> None:
    if key_size < 2048 or key_size % 256:
        raise CryptoOperationError(f"{label} RSA key must be at least 2048 bits")


def _ca_name(identity: PKIIdentity, common_name: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, identity.country),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, identity.state_or_province),
            x509.NameAttribute(NameOID.LOCALITY_NAME, identity.locality),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, identity.organization),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Public Key Infrastructure"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def _authority_information_access(urls: tuple[str, ...]) -> x509.AuthorityInformationAccess:
    return x509.AuthorityInformationAccess(
        [
            x509.AccessDescription(
                AuthorityInformationAccessOID.CA_ISSUERS,
                x509.UniformResourceIdentifier(url),
            )
            for url in urls
        ]
    )


def _crl_distribution_points(urls: tuple[str, ...]) -> x509.CRLDistributionPoints:
    return x509.CRLDistributionPoints(
        [
            x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier(url) for url in urls],
                relative_name=None,
                reasons=None,
                crl_issuer=None,
            )
        ]
    )


def _certificate_policies(urls: tuple[str, ...]) -> x509.CertificatePolicies:
    return x509.CertificatePolicies([x509.PolicyInformation(ANY_POLICY_OID, list(urls))])


def _name_value(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return values[0].value if values else None


def _key_usage_names(usage: x509.KeyUsage) -> list[str]:
    names = []
    for attribute in (
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_cert_sign",
        "crl_sign",
    ):
        if getattr(usage, attribute):
            names.append(attribute)
    return names
