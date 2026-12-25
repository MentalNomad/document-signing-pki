from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import shutil
import stat
import uuid
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.config import Settings
from app.crypto import (
    CryptoOperationError,
    IssuedSigner,
    PKIIdentity,
    SignerIdentity,
    certificate_details,
    certificate_from_record,
    certificate_record,
    certificate_signature_valid,
    colon_hex,
    compromised_signers,
    create_crl,
    crl_signature_valid,
    generate_initial_pki,
    issue_signer_certificate,
    load_rsa_private_key,
    private_key_matches_certificate,
    require_matching_private_key,
    revocation_reason,
    sharing_signer_keys,
    slugify_role,
    utc_now,
    wipe,
)
from app.publication import (
    TRANSACTION_BACKUP_PREFIX,
    PublicationBuilder,
    derived_status,
    expected_status_json,
)
from app.state import (
    StateError,
    StateStore,
    checksum,
    current_checkpoint,
    new_state,
    pki_id,
    semantic_checkpoint,
    validate_state,
    validate_state_cryptography,
)

MAX_BUNDLE_BYTES = 16 * 1024 * 1024
MAX_EXPANDED_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_BUNDLE_FILES = 4096
RECOVERY_REQUIRED = (
    "Import recovery required. Stop writes and publication; preserve both directories, "
    "including .maintenance-backup-* entries, for operator review before retrying."
)


@dataclass(frozen=True, slots=True)
class OperationLogEntry:
    command: str
    output: str


class OperationError(RuntimeError):
    """An administrator-safe service error."""

    def __init__(
        self,
        message: str,
        *,
        operation_log: list[OperationLogEntry] | None = None,
    ) -> None:
        super().__init__(message)
        self.operation_log = operation_log or []


@dataclass(frozen=True, slots=True)
class SetupRequest:
    identity: PKIIdentity
    root_passphrase: bytearray
    issuing_passphrase: bytearray


@dataclass(frozen=True, slots=True)
class IssueRequest:
    signer: SignerIdentity
    validity_days: int
    issuing_key_pem: bytearray
    issuing_key_passphrase: bytearray | None
    output_key_passphrase: bytearray
    pkcs12_passphrase: bytearray | None = None
    supersedes_id: int | None = None
    existing_signer_key_pem: bytearray | None = None
    existing_signer_key_passphrase: bytearray | None = None
    issuance_time: datetime | None = None
    signer_key_size: int = 3072


@dataclass(slots=True)
class OneTimeSecrets:
    private_keys: dict[str, bytearray]
    pkcs12_bytes: bytearray | None = None
    certificate_id: int | None = None
    certificate_fingerprint: str | None = None
    certificate_serial: str | None = None
    warnings: list[str] = field(default_factory=list)
    operation_log: list[OperationLogEntry] = field(default_factory=list)

    def wipe(self) -> None:
        for value in self.private_keys.values():
            wipe(value)
        wipe(self.pkcs12_bytes)


@dataclass(frozen=True, slots=True)
class RevocationResult:
    certificate_ids: tuple[int, ...]
    crl_number: int
    crl_fingerprint: str
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ImportResult:
    heading: str
    message: str
    warnings: tuple[str, ...] = ()


class PKIService:
    def __init__(self, settings: Settings):
        settings.validate()
        self.settings = settings
        self.store = StateStore(settings.state_dir, expected_test_mode=settings.test_mode)
        self.publisher = PublicationBuilder(settings.public_dir, settings.state_dir)

    @property
    def initialized(self) -> bool:
        return self.store.exists

    def require_settled_store(self) -> None:
        # Check both mounts before changing either. An interrupted transaction
        # can leave the only valid copy of some files in a backup directory.
        for root in (self.settings.state_dir, self.settings.public_dir):
            try:
                if any(p.name.startswith(TRANSACTION_BACKUP_PREFIX) for p in root.iterdir()):
                    raise OperationError(RECOVERY_REQUIRED)
            except OSError as exc:
                # A new store may not have a publication directory yet.
                if root == self.settings.public_dir and isinstance(exc, FileNotFoundError):
                    continue
                raise OperationError(
                    "Could not check for pending import recovery. Confirm both directories "
                    "are mounted and readable before retrying."
                ) from exc

    @contextmanager
    def _mutation_lock(self) -> Iterator[None]:
        with self.store.operation_lock():
            self.require_settled_store()
            yield

    def setup(
        self,
        request: SetupRequest,
        *,
        root_key_size: int = 4096,
        issuing_key_size: int = 4096,
        actor: str = "local-admin",
        ceremony_time: datetime | None = None,
    ) -> OneTimeSecrets:
        if not self.settings.enable_initial_setup:
            raise OperationError("initial setup is disabled by configuration")
        if ceremony_time is not None and not self.settings.test_mode:
            raise OperationError("historical ceremony time is restricted to test mode")
        self._validate_identity(request.identity)
        generated = None
        operation_log: list[OperationLogEntry] = []
        try:
            with self._mutation_lock():
                _log(
                    operation_log,
                    f"state.lock({self.settings.state_dir / '.operation.lock'})",
                    "ok",
                )
                if self.store.exists:
                    raise OperationError("the PKI store is already initialized")
                _log(
                    operation_log,
                    f"cryptography.rsa.generate_private_key(root_key_size={root_key_size}, "
                    f"issuing_key_size={issuing_key_size})",
                    "ok",
                )
                generated = generate_initial_pki(
                    request.identity,
                    root_passphrase=request.root_passphrase,
                    issuing_passphrase=request.issuing_passphrase,
                    root_key_size=root_key_size,
                    issuing_key_size=issuing_key_size,
                    now=ceremony_time,
                )
                _log(
                    operation_log,
                    "cryptography.x509.CertificateBuilder.sign(root_ca, issuing_ca)",
                    "ok: Root CA and Issuing CA certificates signed",
                )
                if not certificate_signature_valid(
                    generated.issuing_certificate, generated.root_certificate
                ):
                    raise OperationError("Issuing CA verification failed")
                if not crl_signature_valid(generated.root_crl, generated.root_certificate):
                    raise OperationError("initial Root CRL verification failed")
                if not crl_signature_valid(generated.issuing_crl, generated.issuing_certificate):
                    raise OperationError("initial Issuing CA CRL verification failed")
                _log(
                    operation_log,
                    "cryptography.x509.CertificateRevocationListBuilder.sign(root_ca, issuing_ca)",
                    "ok: initial Root and Issuing CA CRLs signed and verified",
                )

                state = new_state(
                    {
                        "country": request.identity.country,
                        "state_or_province": request.identity.state_or_province,
                        "locality": request.identity.locality,
                        "organization": request.identity.organization,
                        "root_common_name": request.identity.root_common_name,
                        "issuing_common_name": request.identity.issuing_common_name,
                        "contact_email": request.identity.contact_email,
                        "primary_host": request.identity.primary_host,
                        "backup_host": request.identity.backup_host,
                        "initialized_at": utc_now().isoformat(),
                        "profile_version": 1,
                        "test_mode": self.settings.test_mode,
                    }
                )
                root_record = certificate_record(
                    generated.root_certificate, role="root_ca", filename_stem="root-ca"
                )
                root_record.update(id=1, issuer_fingerprint=root_record["fingerprint_sha256"])
                issuing_record = certificate_record(
                    generated.issuing_certificate,
                    role="issuing_ca",
                    filename_stem="document-signing-ca",
                )
                issuing_record.update(id=2, issuer_fingerprint=root_record["fingerprint_sha256"])
                state["certificates"] = [root_record, issuing_record]
                state["next_ids"]["certificate"] = 3
                state["ca_state"] = {
                    "root_ca": {
                        "certificate_id": 1,
                        "next_serial": 0x1001,
                        "next_crl_number": 0x1001,
                        "crl_validity_days": 180,
                    },
                    "issuing_ca": {
                        "certificate_id": 2,
                        "next_serial": 0x2000,
                        "next_crl_number": 0x2001,
                        "crl_validity_days": 30,
                    },
                }
                state["crls"] = [
                    self._crl_record(1, 1, generated.root_crl),
                    self._crl_record(2, 2, generated.issuing_crl),
                ]
                state["next_ids"]["crl"] = 3
                state = self.store.create(state)
                _log(operation_log, "state.create(state.json)", "ok")
                warnings = self._after_commit(
                    state,
                    operation="initial_setup",
                    actor=actor,
                    details={"profile": "application-v1", "test_mode": self.settings.test_mode},
                )
                _log(
                    operation_log,
                    "publication.rebuild(public artifacts)",
                    _format_warnings(warnings),
                )
                return OneTimeSecrets(
                    private_keys={
                        "root-ca-private-key.pem": generated.root_private_key_pem,
                        "issuing-ca-private-key.pem": generated.issuing_private_key_pem,
                    },
                    warnings=warnings,
                    operation_log=operation_log,
                )
        except (CryptoOperationError, StateError, OperationError) as exc:
            _log(operation_log, "initial_setup", f"error: {exc}")
            if generated is not None:
                wipe(generated.root_private_key_pem)
                wipe(generated.issuing_private_key_pem)
            if isinstance(exc, OperationError):
                exc.operation_log.extend(operation_log)
                raise
            raise OperationError(str(exc), operation_log=operation_log) from exc
        finally:
            wipe(request.root_passphrase)
            wipe(request.issuing_passphrase)

    def issue_signer(self, request: IssueRequest, *, actor: str = "local-admin") -> OneTimeSecrets:
        self._validate_signer(request.signer)
        issued: IssuedSigner | None = None
        committed = False
        operation_log: list[OperationLogEntry] = []
        try:
            with self._mutation_lock():
                _log(
                    operation_log,
                    f"state.lock({self.settings.state_dir / '.operation.lock'})",
                    "ok",
                )
                state = self.store.load()
                _log(operation_log, "state.load(state.json)", "ok")
                root_row = self._one_role(state, "root_ca")
                issuing_row = self._one_role(state, "issuing_ca")
                root_cert = certificate_from_record(root_row)
                issuing_cert = certificate_from_record(issuing_row)
                issuing_key = load_rsa_private_key(
                    request.issuing_key_pem, request.issuing_key_passphrase
                )
                require_matching_private_key(issuing_key, issuing_cert)
                _log(
                    operation_log,
                    "cryptography.load_pem_private_key(issuing_key); match public key",
                    "ok",
                )
                existing_key: rsa.RSAPrivateKey | None = None
                if request.existing_signer_key_pem is not None:
                    existing_key = load_rsa_private_key(
                        request.existing_signer_key_pem,
                        request.existing_signer_key_passphrase,
                    )
                    _log(
                        operation_log,
                        "cryptography.load_pem_private_key(existing_signer_key)",
                        "ok",
                    )
                    if request.supersedes_id is None:
                        raise OperationError(
                            "signer key reuse is allowed only for an identified renewal source"
                        )
                if request.supersedes_id is not None:
                    prior = self._certificate_by_id(state, request.supersedes_id)
                    if prior["role"] != "signer":
                        raise OperationError("renewal source must be a signer certificate")
                    if existing_key is not None and not private_key_matches_certificate(
                        existing_key, certificate_from_record(prior)
                    ):
                        raise OperationError(
                            "reused signer key does not match the renewal source certificate"
                        )
                    if existing_key is not None and prior["id"] in compromised_signers(state):
                        raise OperationError(
                            "a signer key marked compromised cannot be reused for renewal"
                        )

                ca_state = state["ca_state"]["issuing_ca"]
                serial = int(ca_state["next_serial"])
                issued = issue_signer_certificate(
                    self._identity_from_state(state),
                    request.signer,
                    issuing_certificate=issuing_cert,
                    issuing_private_key=issuing_key,
                    serial_number=serial,
                    validity_days=request.validity_days,
                    output_passphrase=request.output_key_passphrase,
                    pkcs12_passphrase=request.pkcs12_passphrase,
                    root_certificate=root_cert,
                    existing_private_key=existing_key,
                    now=request.issuance_time,
                    signer_key_size=request.signer_key_size,
                )
                _log(
                    operation_log,
                    f"cryptography.x509.CertificateBuilder.sign(serial={serial:X})",
                    "ok: signer certificate signed",
                )
                if not certificate_signature_valid(issued.certificate, issuing_cert):
                    raise OperationError("new signer certificate failed signature verification")
                _log(operation_log, "verify signer certificate signature", "ok")
                certificate_id = state["next_ids"]["certificate"]
                stem = f"{slugify_role(request.signer.signer_role)}-{serial:X}"
                record = certificate_record(
                    issued.certificate,
                    role="signer",
                    signer_role=request.signer.signer_role,
                    filename_stem=stem,
                    supersedes_id=request.supersedes_id,
                )
                record.update(
                    id=certificate_id,
                    issuer_fingerprint=issuing_row["fingerprint_sha256"],
                )
                state["certificates"].append(record)
                state["next_ids"]["certificate"] += 1
                ca_state["next_serial"] = serial + 1
                state["revision"] += 1
                state["publication_revision"] = min(
                    state["publication_revision"], state["revision"] - 1
                )
                state = self.store.save(state)
                committed = True
                _log(operation_log, "state.save(state.json)", "ok")
                operation = (
                    "certificate_reissued" if request.supersedes_id else "certificate_issued"
                )
                warnings = self._after_commit(
                    state,
                    operation=operation,
                    actor=actor,
                    certificate_fingerprint=record["fingerprint_sha256"],
                    certificate_serial=record["serial_hex"],
                    details={
                        "profile": "officer_document_signing",
                        "supersedes": request.supersedes_id,
                    },
                )
                _log(
                    operation_log,
                    "publication.rebuild(public artifacts)",
                    _format_warnings(warnings),
                )
                return OneTimeSecrets(
                    private_keys={"signer-private-key.pem": issued.private_key_pem},
                    pkcs12_bytes=issued.pkcs12_bytes,
                    certificate_id=certificate_id,
                    certificate_fingerprint=record["fingerprint_sha256"],
                    certificate_serial=record["serial_hex"],
                    warnings=warnings,
                    operation_log=operation_log,
                )
        except (CryptoOperationError, StateError, OperationError) as exc:
            _log(operation_log, "certificate_issuance", f"error: {exc}")
            if issued is not None and not committed:
                wipe(issued.private_key_pem)
                wipe(issued.pkcs12_bytes)
            if isinstance(exc, OperationError):
                exc.operation_log.extend(operation_log)
                raise
            raise OperationError(str(exc), operation_log=operation_log) from exc
        finally:
            wipe(request.issuing_key_pem)
            wipe(request.issuing_key_passphrase)
            wipe(request.output_key_passphrase)
            wipe(request.pkcs12_passphrase)
            wipe(request.existing_signer_key_pem)
            wipe(request.existing_signer_key_passphrase)

    def review_revocation(self, certificate_ids: list[int], reason: str) -> list[dict[str, Any]]:
        return self._revocation_selection(self.store.load(), certificate_ids, reason)

    def _revocation_selection(
        self, state: dict[str, Any], certificate_ids: list[int], reason: str
    ) -> list[dict[str, Any]]:
        if not certificate_ids:
            raise OperationError("select at least one signer certificate")
        try:
            revocation_reason(reason)
        except CryptoOperationError as exc:
            raise OperationError(str(exc)) from exc
        ids = dict.fromkeys(int(value) for value in certificate_ids)
        selected = [self._certificate_by_id(state, value) for value in ids]
        if any(item["role"] != "signer" for item in selected):
            raise OperationError("the normal workflow can revoke signer certificates only")
        already = {item["certificate_id"] for item in state["revocations"]}
        if already.intersection(ids):
            raise OperationError("one or more selected certificates are already revoked")
        if reason == "keyCompromise":
            affected = sharing_signer_keys(state, set(ids)) - already - ids.keys()
            selected.extend(row for row in state["certificates"] if row["id"] in affected)
        return selected

    def revoke_signers(
        self,
        certificate_ids: list[int],
        reason: str,
        *,
        issuing_key_pem: bytearray,
        issuing_key_passphrase: bytearray | None,
        actor: str = "local-admin",
        require_exact_selection: bool = False,
    ) -> RevocationResult:
        try:
            with self._mutation_lock():
                state = self.store.load()
                selected = self._revocation_selection(state, certificate_ids, reason)
                ids = tuple(item["id"] for item in selected)
                if require_exact_selection and set(ids) != set(certificate_ids):
                    raise OperationError("affected certificates changed; review revocation again")
                issuing_row = self._one_role(state, "issuing_ca")
                issuing_cert = certificate_from_record(issuing_row)
                issuing_key = load_rsa_private_key(issuing_key_pem, issuing_key_passphrase)
                require_matching_private_key(issuing_key, issuing_cert)
                now = utc_now()
                ca_state = state["ca_state"]["issuing_ca"]
                crl_number = int(ca_state["next_crl_number"])
                for cert_id in ids:
                    state["revocations"].append(
                        {
                            "certificate_id": cert_id,
                            "revoked_at": now.isoformat(),
                            "reason": reason,
                            "first_crl_number": crl_number,
                        }
                    )
                crl = self._create_current_issuing_crl(
                    state, issuing_cert, issuing_key, crl_number, now
                )
                if not crl_signature_valid(crl, issuing_cert):
                    raise OperationError("generated CRL failed signature verification")
                crl_id = state["next_ids"]["crl"]
                state["crls"].append(self._crl_record(crl_id, issuing_row["id"], crl))
                state["next_ids"]["crl"] += 1
                ca_state["next_crl_number"] = crl_number + 1
                state["revision"] += 1
                state = self.store.save(state)
                warnings = self._after_commit(
                    state,
                    operation="certificates_revoked",
                    actor=actor,
                    details={"count": len(ids), "reason": reason, "crl_number": crl_number},
                )
                for certificate in selected:
                    try:
                        self.store.append_audit(
                            operation="certificate_revoked",
                            result="success",
                            revision=state["revision"],
                            actor=actor,
                            certificate_fingerprint=certificate["fingerprint_sha256"],
                            certificate_serial=certificate["serial_hex"],
                            details={"reason": reason, "crl_number": crl_number},
                        )
                    except Exception as exc:
                        warning = f"Detailed revocation audit needs attention: {type(exc).__name__}"
                        if warning not in warnings:
                            warnings.append(warning)
                der = crl.public_bytes(serialization.Encoding.DER)
                return RevocationResult(
                    ids,
                    crl_number,
                    colon_hex(hashlib.sha256(der).digest()),
                    tuple(warnings),
                )
        except (CryptoOperationError, StateError) as exc:
            raise OperationError(str(exc)) from exc
        finally:
            wipe(issuing_key_pem)
            wipe(issuing_key_passphrase)

    def refresh_issuing_crl(
        self,
        *,
        issuing_key_pem: bytearray,
        issuing_key_passphrase: bytearray | None,
        actor: str = "local-admin",
    ) -> RevocationResult:
        try:
            with self._mutation_lock():
                state = self.store.load()
                issuing_row = self._one_role(state, "issuing_ca")
                issuing_cert = certificate_from_record(issuing_row)
                issuing_key = load_rsa_private_key(issuing_key_pem, issuing_key_passphrase)
                require_matching_private_key(issuing_key, issuing_cert)
                ca_state = state["ca_state"]["issuing_ca"]
                number = int(ca_state["next_crl_number"])
                crl = self._create_current_issuing_crl(
                    state, issuing_cert, issuing_key, number, utc_now()
                )
                if not crl_signature_valid(crl, issuing_cert):
                    raise OperationError("generated CRL failed signature verification")
                crl_id = state["next_ids"]["crl"]
                state["crls"].append(self._crl_record(crl_id, issuing_row["id"], crl))
                state["next_ids"]["crl"] += 1
                ca_state["next_crl_number"] = number + 1
                state["revision"] += 1
                state = self.store.save(state)
                warnings = self._after_commit(
                    state,
                    operation="crl_generated",
                    actor=actor,
                    details={"crl_number": number, "count": len(state["revocations"])},
                )
                der = crl.public_bytes(serialization.Encoding.DER)
                return RevocationResult(
                    (), number, colon_hex(hashlib.sha256(der).digest()), tuple(warnings)
                )
        except (CryptoOperationError, StateError) as exc:
            raise OperationError(str(exc)) from exc
        finally:
            wipe(issuing_key_pem)
            wipe(issuing_key_passphrase)

    def refresh_root_crl(
        self,
        *,
        root_key_pem: bytearray,
        root_key_passphrase: bytearray | None,
        actor: str = "local-admin",
    ) -> RevocationResult:
        try:
            with self._mutation_lock():
                state = self.store.load()
                root_row = self._one_role(state, "root_ca")
                root_cert = certificate_from_record(root_row)
                root_key = load_rsa_private_key(root_key_pem, root_key_passphrase)
                if (
                    root_key.public_key().public_numbers()
                    != root_cert.public_key().public_numbers()
                ):
                    raise CryptoOperationError(
                        "the supplied key does not match the Root CA certificate"
                    )
                ca_state = state["ca_state"]["root_ca"]
                number = int(ca_state["next_crl_number"])
                crl = create_crl(
                    root_cert,
                    root_key,
                    [],
                    crl_number=number,
                    validity_days=int(ca_state["crl_validity_days"]),
                    now=utc_now(),
                )
                if not crl_signature_valid(crl, root_cert):
                    raise OperationError("generated Root CRL failed signature verification")
                crl_id = state["next_ids"]["crl"]
                state["crls"].append(self._crl_record(crl_id, root_row["id"], crl))
                state["next_ids"]["crl"] += 1
                ca_state["next_crl_number"] = number + 1
                state["revision"] += 1
                state = self.store.save(state)
                warnings = self._after_commit(
                    state,
                    operation="root_crl_generated",
                    actor=actor,
                    details={"crl_number": number, "count": 0},
                )
                der = crl.public_bytes(serialization.Encoding.DER)
                return RevocationResult(
                    (), number, colon_hex(hashlib.sha256(der).digest()), tuple(warnings)
                )
        except (CryptoOperationError, StateError) as exc:
            raise OperationError(str(exc)) from exc
        finally:
            wipe(root_key_pem)
            wipe(root_key_passphrase)

    def inventory(
        self,
        *,
        query: str = "",
        status: str = "",
        order: str = "not_after",
    ) -> list[dict[str, Any]]:
        state = self.store.load()
        revocations = {item["certificate_id"]: item for item in state["revocations"]}
        compromised = compromised_signers(state)
        rows = []
        for source in state["certificates"]:
            row = dict(source)
            row["compromised_key"] = row["id"] in compromised
            revocation = revocations.get(row["id"])
            row["revoked_at"] = revocation["revoked_at"] if revocation else None
            row["revocation_reason"] = revocation["reason"] if revocation else None
            try:
                certificate_from_record(row)
                row["status"] = derived_status(row, expiring_days=self.settings.expiring_days)
                row["days_remaining"] = (
                    datetime.fromisoformat(row["not_after"]) - datetime.now(UTC)
                ).days
            except (CryptoOperationError, ValueError, TypeError):
                row["status"] = "malformed/unknown"
                row["days_remaining"] = None
            haystack = " ".join(
                str(row.get(field) or "")
                for field in ("common_name", "email", "signer_role", "organizational_unit")
            ).lower()
            if query and query.lower() not in haystack:
                continue
            if status and row["status"] != status:
                continue
            rows.append(row)
        sorters = {
            "common_name": lambda item: item["common_name"].lower(),
            "not_after": lambda item: item["not_after"],
            "serial": lambda item: int(item["serial_hex"], 16),
            "role": lambda item: item["role"],
        }
        rows.sort(key=sorters.get(order, sorters["not_after"]))
        return rows

    def inspect_certificate(self, certificate_id: int) -> dict[str, Any]:
        state = self.store.load()
        row = self._certificate_by_id(state, certificate_id)
        try:
            certificate = certificate_from_record(row)
        except CryptoOperationError as exc:
            raise OperationError("stored certificate is malformed and cannot be inspected") from exc
        details = certificate_details(certificate)
        now = utc_now()
        within_validity = certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc
        revoked = any(item["certificate_id"] == certificate_id for item in state["revocations"])
        details["compromised_key"] = certificate_id in compromised_signers(state)
        if row["role"] == "root_ca":
            chain_valid = certificate_signature_valid(certificate, certificate) and within_validity
            command = "openssl verify -CAfile ca/root-ca.pem ca/root-ca.pem"
        elif row["role"] == "issuing_ca":
            root = certificate_from_record(self._one_role(state, "root_ca"))
            chain_valid = (
                certificate_signature_valid(certificate, root)
                and certificate_signature_valid(root, root)
                and within_validity
                and root.not_valid_before_utc <= now <= root.not_valid_after_utc
            )
            command = "openssl verify -CAfile ca/root-ca.pem ca/document-signing-ca.pem"
        else:
            issuing = certificate_from_record(self._one_role(state, "issuing_ca"))
            root = certificate_from_record(self._one_role(state, "root_ca"))
            chain_valid = (
                certificate_signature_valid(certificate, issuing)
                and certificate_signature_valid(issuing, root)
                and within_validity
                and issuing.not_valid_before_utc <= now <= issuing.not_valid_after_utc
                and root.not_valid_before_utc <= now <= root.not_valid_after_utc
                and not revoked
                and not details["compromised_key"]
            )
            command = (
                "openssl verify -CAfile ca/root-ca.pem "
                "-untrusted ca/document-signing-ca.pem certs/<certificate>.pem"
            )
        details["chain_valid"] = chain_valid
        details["revoked"] = revoked
        details["openssl_command"] = command
        details["state"] = {
            key: value for key, value in row.items() if key != "certificate_der_b64"
        }
        return details

    def rebuild_publication(self, *, actor: str = "local-admin") -> None:
        with self._mutation_lock():
            state = self.store.load()
            self._rebuild_publication_locked(state, actor=actor)

    def audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.store.read_audit(limit)

    def audit_status(self) -> dict[str, Any]:
        state = self.store.load()
        return self.store.audit_health(state["revision"])

    def publication_status(self) -> dict[str, Any]:
        """Compare local artifacts with state. No network or delivery evidence is consulted."""
        self.require_settled_store()
        state = self.store.load()
        files = {}
        try:
            files = _read_public_directory(self.settings.public_dir)
            problem = "local public files are missing" if not files else None
            if files:
                _assert_publication_matches_state(files, state)
                _verify_public_checksums(files)
        except OSError:
            problem = "local public files could not be read"
        except OperationError as exc:
            problem = str(exc)
        local_current = state["revision"] == state["publication_revision"] and problem is None
        hosts = self._identity_from_state(state).publication_hosts
        expected_crls = []
        for role, filename in (
            ("root_ca", "crl/root-ca.crl"),
            ("issuing_ca", "crl/document-signing-ca.crl"),
        ):
            issuer_id = self._one_role(state, role)["id"]
            latest = max(
                (crl for crl in state["crls"] if crl["issuer_certificate_id"] == issuer_id),
                key=lambda crl: crl["crl_number"],
            )
            der = base64.b64decode(latest["crl_der_b64"], validate=True)
            expected_crls.append(
                {
                    "filename": filename,
                    "number": latest["crl_number"],
                    "next_update": latest["next_update"],
                    "sha256": colon_hex(hashlib.sha256(der).digest()),
                }
            )
        return {
            "state_revision": state["revision"],
            "publication_revision": state["publication_revision"],
            "current": local_current,  # Compatibility: this has always been local only.
            "local_current": local_current,
            "expected_crls": expected_crls,
            "remote_hosts": [
                {"host": host, "delivery": "unknown", "verification": "unverified"}
                for host in hosts
            ],
            "content_sha256": _publication_checkpoint(files) if files else None,
            "problem": problem,
            "public_dir": str(self.settings.public_dir),
        }

    def maintenance_status(self) -> dict[str, Any]:
        self.require_settled_store()
        return {
            "initialized": self.initialized,
            "state_dir": str(self.settings.state_dir),
            "public_dir": str(self.settings.public_dir),
        }

    def export_state_checkpoint(self, *, actor: str = "local-admin") -> bytes:
        with self._mutation_lock():
            state = self.store.save(self.store.load())
            self.store.append_audit(
                operation="state_checkpoint_exported",
                result="success",
                revision=state["revision"],
                actor=actor,
            )
            checkpoint = current_checkpoint(state)
            audit_bytes = (
                self.store.audit_path.read_bytes() if self.store.audit_path.exists() else b""
            )
            return (
                json.dumps(
                    {
                        "checkpoint_type": "document-signing-pki-state",
                        "created_at": utc_now().isoformat(),
                        "pki_id": pki_id(state),
                        "revision": checkpoint["revision"],
                        "semantic_sha256": checkpoint["semantic_sha256"],
                        "audit_event_count": len(audit_bytes.splitlines()),
                        "audit_sha256": hashlib.sha256(audit_bytes).hexdigest(),
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n"
            ).encode("utf-8")

    def export_public_bundle(self, *, actor: str = "local-admin") -> bytes:
        with self._mutation_lock():
            if not self.initialized:
                raise OperationError("PKI store has not been initialized")
            state = self.store.load()
            self._rebuild_publication_locked(state, actor=actor)
            state = self.store.load()
            files = _read_public_directory(self.settings.public_dir)
            return _zip_directory(
                self.settings.public_dir,
                manifest={
                    "bundle_type": "corpsec-pki-public-publication",
                    "created_at": utc_now().isoformat(),
                    "private_material": False,
                    "pki_id": pki_id(state),
                    "revision": state["revision"],
                    "publication_sha256": _publication_checkpoint(files),
                },
            )

    def export_maintenance_bundle(self, *, actor: str = "local-admin") -> bytes:
        secret = self._bundle_integrity_secret()
        with self._mutation_lock():
            state = self.store.save(self.store.load())
            self.store.append_audit(
                operation="maintenance_bundle_exported",
                result="success",
                revision=state["revision"],
                actor=actor,
            )
            files = {
                "state.json": self.store.path.read_bytes(),
            }
            if self.store.audit_path.exists():
                files["audit.jsonl"] = self.store.audit_path.read_bytes()
            integrity = _maintenance_integrity(files, secret)
            files["manifest.json"] = json.dumps(
                {
                    "bundle_type": "corpsec-pki-full-maintenance-status",
                    "created_at": utc_now().isoformat(),
                    "integrity": integrity,
                    "private_material": False,
                    "schema_version": state["schema_version"],
                    "revision": state["revision"],
                    "pki_id": pki_id(state),
                    "semantic_sha256": semantic_checkpoint(state),
                },
                indent=2,
                sort_keys=True,
            ).encode("utf-8")
        for name, data in files.items():
            _reject_private_material(data, name)
        return _zip_files(files)

    def import_public_bundle(
        self,
        bundle: bytes,
        *,
        replace_existing: bool,
        actor: str = "local-admin",
    ) -> ImportResult:
        files = _read_zip(bundle)
        _verify_public_bundle(files)
        with self._mutation_lock():
            if self.initialized:
                state = self.store.load()
                _assert_publication_matches_state(files, state)
            if (
                self.settings.public_dir.exists()
                and any(self.settings.public_dir.iterdir())
                and not replace_existing
            ):
                raise OperationError(
                    "public directory is not empty; explicit replacement is required"
                )
            with _import_backups((self.settings.public_dir, set())) as backups:
                _replace_directory(
                    self.settings.public_dir,
                    files,
                    skip_names={"manifest.json"},
                    preserve_names={backups[self.settings.public_dir].name},
                )
                if self.initialized:
                    self.store.append_audit(
                        operation="publication_bundle_imported",
                        result="success",
                        revision=state["revision"],
                        actor=actor,
                    )
        return ImportResult(
            "Publication bundle imported",
            f"Imported {len(files)} public files into {self.settings.public_dir}.",
        )

    def import_maintenance_bundle(
        self,
        bundle: bytes,
        *,
        replace_existing: bool,
        actor: str = "local-admin",
        expected_bundle_sha256: str | None = None,
    ) -> ImportResult:
        if expected_bundle_sha256 and not hmac.compare_digest(
            expected_bundle_sha256, hashlib.sha256(bundle).hexdigest()
        ):
            raise OperationError("uploaded bundle changed after its preview")
        files, state, audit = self._read_maintenance_bundle(bundle)
        with self._mutation_lock():
            if self.initialized:
                current = self.store.load()
                _assert_maintenance_descendant(current, state)
            else:
                self._assert_recovery_anchor(state)
            if self.initialized and not replace_existing:
                raise OperationError("local state already exists; explicit replacement is required")
            with _import_backups(
                (self.settings.state_dir, {self.store.lock_path.name}),
                (self.settings.public_dir, set()),
            ):
                state = self.store.save(state, allow_restore=True)
                if audit is not None:
                    _atomic_private_write(self.store.audit_path, audit)
                self.publisher.rebuild(state)
                state["publication_revision"] = state["revision"]
                self.store.save(state)
                self.store.append_audit(
                    operation="maintenance_bundle_imported",
                    result="success",
                    revision=state["revision"],
                    actor=actor,
                )
        return ImportResult(
            "Maintenance status imported",
            f"Imported state revision {state['revision']} and rebuilt public files.",
        )

    def preview_maintenance_bundle(
        self, bundle: bytes, *, replace_existing: bool
    ) -> dict[str, Any]:
        files, state, _audit = self._read_maintenance_bundle(bundle)
        with self.store.operation_lock():
            current = None
            try:
                self.require_settled_store()
                current = self.store.load() if self.initialized else None
                if current is not None:
                    _assert_maintenance_descendant(current, state)
                else:
                    self._assert_recovery_anchor(state)
                if current is not None and not replace_existing:
                    raise OperationError(
                        "local state already exists; explicit replacement is required"
                    )
                allowed = True
                message = "Bundle is eligible for import."
            except OperationError as exc:
                allowed = False
                message = str(exc)
        result: dict[str, Any] = {
            "allowed": allowed,
            "message": message,
            "bundle_sha256": hashlib.sha256(bundle).hexdigest(),
            "pki_id": pki_id(state),
            "revision": state["revision"],
            "certificate_count": len(state["certificates"]),
            "signer_count": sum(row["role"] == "signer" for row in state["certificates"]),
            "crl_count": len(state["crls"]),
            "revocation_count": len(state["revocations"]),
            "continuity_checkpoints": len(state.get("continuity", {}).get("checkpoints", [])),
        }
        if current is not None:
            result["current_revision"] = current["revision"]
            result["current_certificate_count"] = len(current["certificates"])
            result["current_crl_count"] = len(current["crls"])
            result["current_revocation_count"] = len(current["revocations"])
        return result

    def _read_maintenance_bundle(
        self, bundle: bytes
    ) -> tuple[dict[str, bytes], dict[str, Any], bytes | None]:
        files = _read_zip(bundle)
        manifest = _json_file(files, "manifest.json")
        if manifest.get("bundle_type") != "corpsec-pki-full-maintenance-status":
            raise OperationError("uploaded archive is not a full maintenance status bundle")
        if set(files) - {"manifest.json", "state.json", "audit.jsonl"}:
            raise OperationError("maintenance bundle contains unsupported files")
        integrity = manifest.get("integrity")
        if not isinstance(integrity, dict) or not hmac.compare_digest(
            str(integrity.get("hmac_sha256", "")),
            _maintenance_integrity(
                {name: data for name, data in files.items() if name != "manifest.json"},
                self._bundle_integrity_secret(),
            )["hmac_sha256"],
        ):
            raise OperationError("maintenance bundle integrity verification failed")
        state_bytes = files.get("state.json")
        if not state_bytes:
            raise OperationError("maintenance bundle is missing state.json")
        _reject_private_material(state_bytes, "state.json")
        try:
            state = json.loads(state_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OperationError("state.json is not valid JSON") from exc
        if state.get("checksum_sha256") != checksum(state):
            raise OperationError("state.json checksum validation failed")
        try:
            validate_state(state)
        except StateError as exc:
            raise OperationError(str(exc)) from exc
        try:
            validate_state_cryptography(state)
        except (CryptoOperationError, StateError, ValueError, TypeError) as exc:
            raise OperationError(
                "maintenance state contains invalid cryptographic objects"
            ) from exc
        if state["store_config"].get("test_mode") is not self.settings.test_mode:
            raise OperationError("maintenance state belongs to a different test/production profile")
        _verify_maintenance_manifest(manifest, state)
        audit = files.get("audit.jsonl")
        if audit is not None:
            _reject_private_material(audit, "audit.jsonl")
        return files, state, audit

    def _assert_recovery_anchor(self, state: dict[str, Any]) -> None:
        if self.settings.test_mode:
            return
        if not self.settings.recovery_pki_id or not self.settings.recovery_checkpoint:
            raise OperationError(
                "empty production recovery requires CORPSEC_RECOVERY_PKI_ID and "
                "CORPSEC_RECOVERY_CHECKPOINT from an independently retained checkpoint"
            )
        if _compact_fingerprint(pki_id(state)) != _compact_fingerprint(
            self.settings.recovery_pki_id
        ):
            raise OperationError("maintenance bundle does not match the recovery PKI identity")
        revision_text, digest = self.settings.recovery_checkpoint.split(":", 1)
        expected = {"revision": int(revision_text), "semantic_sha256": digest}
        checkpoints = state.get("continuity", {}).get("checkpoints", [])
        if expected != current_checkpoint(state) and expected not in checkpoints:
            raise OperationError("maintenance bundle does not include the recovery checkpoint")

    def reset_local_store(self, *, confirmation: str) -> ImportResult:
        if not self.settings.enable_reset:
            raise OperationError("local reset is disabled by configuration")
        if confirmation != "DELETE LOCAL PKI STATE":
            raise OperationError("reset confirmation phrase did not match")
        with self._mutation_lock():
            _clear_directory(self.settings.state_dir, preserve_names={self.store.lock_path.name})
            _clear_directory(self.settings.public_dir)
        return ImportResult(
            "Local PKI state reset",
            "Deleted local state and public publication contents. The store is now uninitialized.",
        )

    def _bundle_integrity_secret(self) -> bytes:
        secret = self.settings.bundle_integrity_secret
        if not secret:
            raise OperationError(
                "full maintenance bundles require CORPSEC_MAINTENANCE_BUNDLE_SECRET"
            )
        return secret.encode("utf-8")

    def _rebuild_publication_locked(
        self, state: dict[str, Any], *, actor: str = "local-admin"
    ) -> None:
        self.publisher.rebuild(state)
        state["publication_revision"] = state["revision"]
        state = self.store.save(state)
        self.store.append_audit(
            operation="publication_generated",
            result="success",
            revision=state["revision"],
            actor=actor,
        )

    def _after_commit(
        self,
        state: dict[str, Any],
        *,
        operation: str,
        actor: str = "local-admin",
        certificate_fingerprint: str | None = None,
        certificate_serial: str | None = None,
        details: dict[str, str | int | bool | None] | None = None,
    ) -> list[str]:
        warnings = []
        try:
            self.store.append_audit(
                operation=operation,
                result="success",
                revision=state["revision"],
                actor=actor,
                certificate_fingerprint=certificate_fingerprint,
                certificate_serial=certificate_serial,
                details=details,
            )
        except Exception as exc:
            warnings.append(f"Audit append needs attention: {type(exc).__name__}")
        try:
            self.publisher.rebuild(state)
            state["publication_revision"] = state["revision"]
            self.store.save(state)
        except Exception as exc:
            warnings.append(
                f"Local public files need an operator rebuild: {type(exc).__name__}. "
                "Do not distribute them until the rebuild succeeds."
            )
        return warnings

    def _create_current_issuing_crl(
        self,
        state: dict[str, Any],
        issuing_certificate: x509.Certificate,
        issuing_key: rsa.RSAPrivateKey,
        number: int,
        now: datetime,
    ) -> x509.CertificateRevocationList:
        revocations = []
        for item in state["revocations"]:
            cert = self._certificate_by_id(state, item["certificate_id"])
            if cert["issuer_fingerprint"] != colon_hex(
                issuing_certificate.fingerprint(hashes.SHA256())
            ):
                continue
            revocations.append(
                (
                    int(cert["serial_hex"], 16),
                    datetime.fromisoformat(item["revoked_at"]),
                    item["reason"],
                )
            )
        return create_crl(
            issuing_certificate,
            issuing_key,
            revocations,
            crl_number=number,
            validity_days=int(state["ca_state"]["issuing_ca"]["crl_validity_days"]),
            now=now,
        )

    @staticmethod
    def _crl_record(
        crl_id: int,
        issuer_certificate_id: int,
        crl: x509.CertificateRevocationList,
    ) -> dict[str, Any]:
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        return {
            "id": crl_id,
            "issuer_certificate_id": issuer_certificate_id,
            "crl_number": number,
            "this_update": crl.last_update_utc.isoformat(),
            "next_update": crl.next_update_utc.isoformat(),
            "crl_der_b64": base64.b64encode(crl.public_bytes(serialization.Encoding.DER)).decode(
                "ascii"
            ),
            "verified": True,
            "created_at": utc_now().isoformat(),
        }

    @staticmethod
    def _one_role(state: dict[str, Any], role: str) -> dict[str, Any]:
        matches = [item for item in state["certificates"] if item["role"] == role]
        if len(matches) != 1:
            raise StateError(f"expected exactly one {role} certificate")
        return matches[0]

    @staticmethod
    def _certificate_by_id(state: dict[str, Any], certificate_id: int) -> dict[str, Any]:
        try:
            return next(item for item in state["certificates"] if item["id"] == certificate_id)
        except StopIteration as exc:
            raise OperationError("certificate not found") from exc

    @staticmethod
    def _identity_from_state(state: dict[str, Any]) -> PKIIdentity:
        config = state["store_config"]
        return PKIIdentity(
            country=config["country"],
            state_or_province=config["state_or_province"],
            locality=config["locality"],
            organization=config["organization"],
            root_common_name=config["root_common_name"],
            issuing_common_name=config["issuing_common_name"],
            contact_email=config["contact_email"],
            primary_host=config["primary_host"],
            backup_host=config["backup_host"],
        )

    @staticmethod
    def _validate_identity(identity: PKIIdentity) -> None:
        if len(identity.country) != 2 or not identity.country.isalpha():
            raise OperationError("country must be a two-letter code")
        for hostname in identity.publication_hosts:
            if not hostname or "/" in hostname or ":" in hostname or " " in hostname:
                raise OperationError("publication hostnames must be bare DNS names")
        if identity.primary_host.lower() == identity.backup_host.lower():
            raise OperationError("primary and backup publication hosts must differ")
        required = (
            identity.state_or_province,
            identity.locality,
            identity.organization,
            identity.root_common_name,
            identity.issuing_common_name,
            identity.contact_email,
        )
        if any(not value.strip() for value in required):
            raise OperationError("all PKI identity fields are required")

    @staticmethod
    def _validate_signer(signer: SignerIdentity) -> None:
        if not signer.common_name.strip() or len(signer.common_name) > 128:
            raise OperationError("signer name is required and must be at most 128 characters")
        if "@" not in signer.email or len(signer.email) > 254:
            raise OperationError("a valid signer email address is required")
        if not signer.organizational_unit.strip() or len(signer.organizational_unit) > 128:
            raise OperationError("organizational title is required")
        if not signer.signer_role.strip() or len(signer.signer_role) > 64:
            raise OperationError("signer role is required")


def _log(entries: list[OperationLogEntry], command: str, output: str) -> None:
    entries.append(OperationLogEntry(command=command, output=output))


def _format_warnings(warnings: list[str]) -> str:
    if not warnings:
        return "ok"
    return "completed with warnings:\n" + "\n".join(warnings)


PRIVATE_KEY_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
)


def _reject_private_material(data: bytes, name: str) -> None:
    if any(marker in data for marker in PRIVATE_KEY_MARKERS):
        raise OperationError(f"refusing private-key material in {name}")
    lower = Path(name).name.lower()
    if lower.endswith((".key", ".p12", ".pfx", ".key.pem")):
        raise OperationError(f"refusing secret-bearing filename in bundle: {name}")


def _zip_directory(root: Path, *, manifest: dict[str, Any]) -> bytes:
    root = root.resolve()
    files = {"manifest.json": json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if any(part.startswith(TRANSACTION_BACKUP_PREFIX) for part in Path(relative).parts):
            continue
        data = path.read_bytes()
        _reject_private_material(data, relative)
        files[relative] = data
    return _zip_files(files)


def _zip_files(files: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            _safe_zip_name(name)
            _reject_private_material(data, name)
            archive.writestr(name, data)
    return output.getvalue()


def _maintenance_integrity(files: dict[str, bytes], secret: bytes) -> dict[str, Any]:
    digests = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())}
    payload = json.dumps(
        {"bundle_type": "corpsec-pki-full-maintenance-status", "files": digests},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return {
        "algorithm": "HMAC-SHA-256",
        "files": digests,
        "hmac_sha256": hmac.new(secret, payload, hashlib.sha256).hexdigest(),
    }


def _compact_fingerprint(value: str) -> str:
    return value.replace(":", "").upper()


def _verify_maintenance_manifest(manifest: dict[str, Any], state: dict[str, Any]) -> None:
    expected = {
        "schema_version": state["schema_version"],
        "revision": state["revision"],
        "pki_id": pki_id(state),
        "semantic_sha256": semantic_checkpoint(state),
    }
    for name, value in expected.items():
        if name in manifest and manifest[name] != value:
            raise OperationError(f"maintenance manifest {name} does not match state.json")
    if state.get("continuity") and any(name not in manifest for name in expected):
        raise OperationError("maintenance manifest is missing continuity identity fields")


def _assert_maintenance_descendant(current: dict[str, Any], incoming: dict[str, Any]) -> None:
    if pki_id(incoming) != pki_id(current):
        raise OperationError("maintenance bundle belongs to a different PKI")
    if incoming["revision"] < current["revision"]:
        raise OperationError("maintenance bundle is stale; refusing to replace newer local state")
    if incoming["revision"] == current["revision"]:
        if semantic_checkpoint(incoming) != semantic_checkpoint(current):
            raise OperationError(
                "maintenance bundle diverges from local state at the same revision"
            )
        return
    local_checkpoint = current_checkpoint(current)
    incoming_checkpoints = incoming.get("continuity", {}).get("checkpoints", [])
    if local_checkpoint not in incoming_checkpoints:
        raise OperationError(
            "maintenance bundle is not a descendant of local state; refusing a divergent fork"
        )


def _publication_checkpoint(files: dict[str, bytes]) -> str:
    digests = {
        name: hashlib.sha256(data).hexdigest()
        for name, data in sorted(files.items())
        if name != "manifest.json"
    }
    return hashlib.sha256(
        json.dumps(digests, sort_keys=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()


def _read_public_directory(root: Path) -> dict[str, bytes]:
    if not root.exists():
        return {}
    files = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if any(part.startswith(TRANSACTION_BACKUP_PREFIX) for part in Path(relative).parts):
            continue
        files[relative] = path.read_bytes()
    return files


def _assert_publication_matches_state(files: dict[str, bytes], state: dict[str, Any]) -> None:
    try:
        revision = int(files["status/revision.txt"].decode("ascii").strip())
    except (KeyError, UnicodeDecodeError, ValueError) as exc:
        raise OperationError("public publication has an invalid state revision") from exc
    if revision != state["revision"]:
        raise OperationError("public publication revision does not match authoritative state")

    root_row = next(row for row in state["certificates"] if row["role"] == "root_ca")
    issuing_row = next(row for row in state["certificates"] if row["role"] == "issuing_ca")
    root = certificate_from_record(root_row)
    issuing = certificate_from_record(issuing_row)
    expected_fixed = {
        "ca/root-ca.cer": root.public_bytes(serialization.Encoding.DER),
        "ca/root-ca.pem": root.public_bytes(serialization.Encoding.PEM),
        "ca/document-signing-ca.cer": issuing.public_bytes(serialization.Encoding.DER),
        "ca/document-signing-ca.pem": issuing.public_bytes(serialization.Encoding.PEM),
        "ca/chain.pem": issuing.public_bytes(serialization.Encoding.PEM)
        + root.public_bytes(serialization.Encoding.PEM),
        "status/certificates.json": expected_status_json(state),
    }
    current_crls: dict[int, dict[str, Any]] = {}
    for crl in state["crls"]:
        prior = current_crls.get(crl["issuer_certificate_id"])
        if prior is None or crl["crl_number"] > prior["crl_number"]:
            current_crls[crl["issuer_certificate_id"]] = crl
    expected_fixed["crl/root-ca.crl"] = base64.b64decode(
        current_crls[root_row["id"]]["crl_der_b64"], validate=True
    )
    expected_fixed["crl/document-signing-ca.crl"] = base64.b64decode(
        current_crls[issuing_row["id"]]["crl_der_b64"], validate=True
    )
    for name, expected in expected_fixed.items():
        if files.get(name) != expected:
            raise OperationError(f"public publication does not match state: {name}")

    expected_signer_files = set()
    for row in state["certificates"]:
        if row["role"] != "signer":
            continue
        certificate = certificate_from_record(row)
        for suffix, encoding in (
            ("cer", serialization.Encoding.DER),
            ("pem", serialization.Encoding.PEM),
        ):
            name = f"certs/{row['filename_stem']}.{suffix}"
            expected_signer_files.add(name)
            if files.get(name) != certificate.public_bytes(encoding):
                raise OperationError(f"public publication does not match state: {name}")
    actual_signer_files = {
        name
        for name in files
        if Path(name).parent.as_posix() == "certs" and Path(name).suffix in {".cer", ".pem"}
    }
    if actual_signer_files != expected_signer_files:
        raise OperationError("public signer certificate set does not match authoritative state")
    expected_names = (
        set(expected_fixed)
        | expected_signer_files
        | {
            "policy/cps.html",
            "fingerprints.txt",
            "index.html",
            "SHA256SUMS",
            "status/revision.txt",
        }
    )
    actual_names = set(files) - {"manifest.json"}
    if actual_names != expected_names:
        raise OperationError("public publication contains unexpected or missing files")

    manifest = files.get("manifest.json")
    if manifest is not None:
        parsed = _json_file(files, "manifest.json")
        if "pki_id" in parsed and parsed["pki_id"] != pki_id(state):
            raise OperationError("public bundle PKI identity does not match authoritative state")
        if "revision" in parsed and parsed["revision"] != state["revision"]:
            raise OperationError("public bundle manifest revision does not match state")


def _read_zip(bundle: bytes) -> dict[str, bytes]:
    if len(bundle) > MAX_BUNDLE_BYTES:
        raise OperationError("bundle exceeds the 16 MiB import limit")
    try:
        archive = zipfile.ZipFile(io.BytesIO(bundle))
    except zipfile.BadZipFile as exc:
        raise OperationError("uploaded bundle is not a valid ZIP archive") from exc
    files: dict[str, bytes] = {}
    total = 0
    with archive:
        entries = archive.infolist()
        if len(entries) > MAX_BUNDLE_FILES:
            raise OperationError("bundle contains too many files")
        for info in entries:
            if info.is_dir():
                continue
            if info.flag_bits & 0x1:
                raise OperationError(f"encrypted ZIP entries are not allowed: {info.filename}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise OperationError(f"symbolic links are not allowed in bundles: {info.filename}")
            name = _safe_zip_name(info.filename)
            if name in files:
                raise OperationError(f"bundle contains a duplicate file: {name}")
            total += info.file_size
            if total > MAX_EXPANDED_BUNDLE_BYTES:
                raise OperationError("expanded bundle exceeds the 64 MiB safety limit")
            try:
                data = archive.read(info)
            except (NotImplementedError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
                raise OperationError(f"could not read ZIP entry: {name}") from exc
            _reject_private_material(data, name)
            files[name] = data
    if not files:
        raise OperationError("uploaded bundle is empty")
    return files


def _safe_zip_name(name: str) -> str:
    normalized = Path(name)
    if name.startswith("/") or ".." in normalized.parts or not name.strip():
        raise OperationError(f"unsafe archive path: {name}")
    return normalized.as_posix()


def _json_file(files: dict[str, bytes], name: str) -> dict[str, Any]:
    data = files.get(name)
    if data is None:
        raise OperationError(f"bundle is missing {name}")
    try:
        parsed = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OperationError(f"{name} is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise OperationError(f"{name} must contain a JSON object")
    return parsed


def _verify_public_checksums(files: dict[str, bytes]) -> None:
    try:
        checksum_lines = files["SHA256SUMS"].decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise OperationError("SHA256SUMS must be ASCII text") from exc
    checksummed: set[str] = set()
    for line in checksum_lines:
        if not line.strip():
            continue
        try:
            expected, relative = line.split(maxsplit=1)
        except ValueError as exc:
            raise OperationError("SHA256SUMS contains a malformed line") from exc
        relative = relative.removeprefix("./")
        if relative in checksummed or relative in {"SHA256SUMS", "manifest.json"}:
            raise OperationError("SHA256SUMS contains a duplicate or forbidden entry")
        if len(expected) != 64 or any(
            character not in "0123456789abcdef" for character in expected
        ):
            raise OperationError("SHA256SUMS contains an invalid SHA-256 digest")
        actual = files.get(relative)
        if actual is None:
            raise OperationError(f"SHA256SUMS refers to missing file: {relative}")
        if hashlib.sha256(actual).hexdigest() != expected:
            raise OperationError(f"checksum mismatch for {relative}")
        checksummed.add(relative)
    expected_files = set(files) - {"manifest.json", "SHA256SUMS"}
    if checksummed != expected_files:
        raise OperationError("SHA256SUMS must cover every public file exactly once")


def _verify_public_bundle(files: dict[str, bytes]) -> None:
    manifest = _json_file(files, "manifest.json")
    if manifest.get("bundle_type") != "corpsec-pki-public-publication":
        raise OperationError("uploaded archive is not a public publication bundle")
    required = {
        "SHA256SUMS",
        "ca/root-ca.cer",
        "ca/root-ca.pem",
        "ca/document-signing-ca.cer",
        "ca/document-signing-ca.pem",
        "ca/chain.pem",
        "crl/root-ca.crl",
        "crl/document-signing-ca.crl",
        "status/certificates.json",
        "index.html",
    }
    missing = sorted(required - set(files))
    if missing:
        raise OperationError("public bundle is missing required files: " + ", ".join(missing))
    for name in files:
        if name in {"manifest.json", "SHA256SUMS", "fingerprints.txt", "index.html"}:
            continue
        if name in {
            "ca/root-ca.cer",
            "ca/root-ca.pem",
            "ca/document-signing-ca.cer",
            "ca/document-signing-ca.pem",
            "ca/chain.pem",
            "crl/root-ca.crl",
            "crl/document-signing-ca.crl",
            "policy/cps.html",
            "status/certificates.json",
            "status/revision.txt",
        }:
            continue
        path = Path(name)
        if path.parent.as_posix() == "certs" and path.suffix in {".cer", ".pem"} and path.stem:
            continue
        raise OperationError(f"public bundle contains an unsupported file: {name}")
    _verify_public_checksums(files)
    try:
        root = x509.load_der_x509_certificate(files["ca/root-ca.cer"])
        issuing = x509.load_der_x509_certificate(files["ca/document-signing-ca.cer"])
        root_pem = x509.load_pem_x509_certificate(files["ca/root-ca.pem"])
        issuing_pem = x509.load_pem_x509_certificate(files["ca/document-signing-ca.pem"])
        root_crl = x509.load_der_x509_crl(files["crl/root-ca.crl"])
        issuing_crl = x509.load_der_x509_crl(files["crl/document-signing-ca.crl"])
    except (KeyError, ValueError) as exc:
        raise OperationError("public bundle contains an invalid certificate or CRL") from exc
    if root.public_bytes(serialization.Encoding.DER) != root_pem.public_bytes(
        serialization.Encoding.DER
    ) or issuing.public_bytes(serialization.Encoding.DER) != issuing_pem.public_bytes(
        serialization.Encoding.DER
    ):
        raise OperationError("public bundle DER and PEM certificates do not match")
    if not certificate_signature_valid(root, root) or not certificate_signature_valid(
        issuing, root
    ):
        raise OperationError("public CA certificate signatures are invalid")
    if not crl_signature_valid(root_crl, root) or not crl_signature_valid(issuing_crl, issuing):
        raise OperationError("public CRL signatures are invalid")
    try:
        chain_parts = files["ca/chain.pem"].split(b"-----END CERTIFICATE-----")
        chain_certs = [
            x509.load_pem_x509_certificate(part + b"-----END CERTIFICATE-----")
            for part in chain_parts
            if b"-----BEGIN CERTIFICATE-----" in part
        ]
    except (KeyError, ValueError) as exc:
        raise OperationError("public bundle chain.pem is invalid") from exc
    expected_chain = [
        issuing.public_bytes(serialization.Encoding.DER),
        root.public_bytes(serialization.Encoding.DER),
    ]
    if [cert.public_bytes(serialization.Encoding.DER) for cert in chain_certs] != expected_chain:
        raise OperationError("public bundle chain.pem does not match the CA certificates")
    signer_cer_stems = {
        Path(name).stem
        for name in files
        if Path(name).parent.as_posix() == "certs" and Path(name).suffix == ".cer"
    }
    signer_pem_stems = {
        Path(name).stem
        for name in files
        if Path(name).parent.as_posix() == "certs" and Path(name).suffix == ".pem"
    }
    if signer_cer_stems != signer_pem_stems:
        raise OperationError("public signer certificate DER/PEM pairs are incomplete")
    try:
        for stem in signer_cer_stems:
            der_certificate = x509.load_der_x509_certificate(files[f"certs/{stem}.cer"])
            pem_certificate = x509.load_pem_x509_certificate(files[f"certs/{stem}.pem"])
            if der_certificate.public_bytes(
                serialization.Encoding.DER
            ) != pem_certificate.public_bytes(serialization.Encoding.DER):
                raise OperationError(f"public signer certificate pair does not match: {stem}")
            if not certificate_signature_valid(der_certificate, issuing):
                raise OperationError(f"public signer certificate signature is invalid: {stem}")
        revision = int(files["status/revision.txt"].decode("ascii").strip())
    except (UnicodeDecodeError, ValueError) as exc:
        raise OperationError("public bundle state revision is invalid") from exc
    if revision < 1:
        raise OperationError("public bundle state revision is invalid")
    root_id = colon_hex(root.fingerprint(hashes.SHA256()))
    if "pki_id" in manifest and manifest["pki_id"] != root_id:
        raise OperationError("public bundle manifest PKI identity is invalid")
    if "revision" in manifest and manifest["revision"] != revision:
        raise OperationError("public bundle manifest revision is invalid")
    if "publication_sha256" in manifest and manifest[
        "publication_sha256"
    ] != _publication_checkpoint(files):
        raise OperationError("public bundle manifest publication checkpoint is invalid")
    _verify_public_status(files, root, issuing, issuing_crl)


def _verify_public_status(
    files: dict[str, bytes],
    root: x509.Certificate,
    issuing: x509.Certificate,
    issuing_crl: x509.CertificateRevocationList,
) -> None:
    try:
        status = json.loads(files["status/certificates.json"])
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OperationError("public status JSON is invalid") from exc
    rows = status.get("certificates") if isinstance(status, dict) else None
    if not isinstance(status, dict) or status.get("schema") != 1 or not isinstance(rows, list):
        raise OperationError("public status JSON has an unsupported schema")
    certificates = {
        colon_hex(root.fingerprint(hashes.SHA256())): ("root_ca", root),
        colon_hex(issuing.fingerprint(hashes.SHA256())): ("issuing_ca", issuing),
    }
    for name, data in files.items():
        if name.startswith("certs/") and name.endswith(".cer"):
            certificate = x509.load_der_x509_certificate(data)
            fingerprint = colon_hex(certificate.fingerprint(hashes.SHA256()))
            if fingerprint in certificates:
                raise OperationError("public status contains duplicate CA/signer identity")
            certificates[fingerprint] = ("signer", certificate)
    if len(rows) != len(certificates):
        raise OperationError("public status does not describe the complete certificate set")
    revoked_serials = {item.serial_number for item in issuing_crl}
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise OperationError("public status contains an invalid certificate record")
        fingerprint = row.get("fingerprint_sha256")
        if fingerprint not in certificates or fingerprint in seen:
            raise OperationError("public status contains an unknown or duplicate certificate")
        seen.add(fingerprint)
        role, certificate = certificates[fingerprint]
        if row.get("role") != role or row.get("serial") != format(certificate.serial_number, "X"):
            raise OperationError("public status certificate identity does not match encoding")
        if row.get("issuer") != certificate.issuer.rfc4514_string():
            raise OperationError("public status issuer does not match certificate encoding")
        if row.get("common_name") != _certificate_name_value(certificate, NameOID.COMMON_NAME):
            raise OperationError("public status subject does not match certificate encoding")
        is_revoked = certificate.serial_number in revoked_serials and role == "signer"
        if (row.get("status") == "revoked") != is_revoked:
            raise OperationError("public status revocation status does not match the CRL")
        if is_revoked and not isinstance(row.get("revoked_at"), str):
            raise OperationError("public status is missing a revoked-at timestamp")
    if seen != set(certificates):
        raise OperationError("public status omits a published certificate")


def _certificate_name_value(
    certificate: x509.Certificate, oid: x509.ObjectIdentifier
) -> str | None:
    values = certificate.subject.get_attributes_for_oid(oid)
    return values[0].value if values else None


def _replace_directory(
    root: Path,
    files: dict[str, bytes],
    *,
    skip_names: set[str],
    preserve_names: set[str] | None = None,
) -> None:
    root.mkdir(mode=0o755, parents=True, exist_ok=True)
    _clear_directory(root, preserve_names=preserve_names)
    for name, data in files.items():
        if name in skip_names:
            continue
        target = (root / name).resolve()
        if root.resolve() not in target.parents:
            raise OperationError(f"unsafe target path: {name}")
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o644)


@contextmanager
def _import_backups(*roots: tuple[Path, set[str]]) -> Iterator[dict[Path, Path]]:
    """Keep complete originals until every participating mount has recovered."""
    backups: dict[Path, Path] = {}
    try:
        for root, preserved in roots:
            backups[root] = _backup_directory(root, preserve_names=preserved)
        yield backups
    except Exception:
        failed = None
        for root, preserved in reversed(roots):
            if root not in backups:
                continue
            try:
                _restore_backup(root, backups[root], preserve_names=preserved)
            except Exception as exc:
                # A broken publication mount must not prevent private state recovery.
                failed = exc
        if failed is not None:
            raise OperationError(RECOVERY_REQUIRED) from failed
        _discard_backups(backups)
        raise
    else:
        _discard_backups(backups)


def _discard_backups(backups: dict[Path, Path]) -> None:
    try:
        for backup in backups.values():
            shutil.rmtree(backup)
    except OSError as exc:
        raise OperationError(RECOVERY_REQUIRED) from exc


def _backup_directory(root: Path, *, preserve_names: set[str] | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    preserved = preserve_names or set()
    backup = root / f"{TRANSACTION_BACKUP_PREFIX}{uuid.uuid4().hex}"
    backup.mkdir(mode=0o700)
    try:
        for path in list(root.iterdir()):
            if path.name == backup.name or path.name in preserved:
                continue
            path.replace(backup / path.name)
    except Exception:
        # The root still holds unmoved originals. Never clear it on this path.
        try:
            for path in list(backup.iterdir()):
                path.replace(root / path.name)
            backup.rmdir()
        except Exception as exc:
            raise OperationError(RECOVERY_REQUIRED) from exc
        raise
    return backup


def _restore_backup(root: Path, backup: Path, *, preserve_names: set[str] | None = None) -> None:
    preserved = (preserve_names or set()) | {backup.name}
    originals = list(backup.iterdir())
    _clear_directory(root, preserve_names=preserved)
    for path in originals:
        destination = root / path.name
        if not path.is_symlink() and path.is_dir():
            shutil.copytree(path, destination, symlinks=True)
        else:
            shutil.copy2(path, destination, follow_symlinks=False)


def _clear_directory(root: Path, *, preserve_names: set[str] | None = None) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for path in root.iterdir():
        if path.name in (preserve_names or set()):
            continue
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()


def _atomic_private_write(target: Path, data: bytes) -> None:
    temporary = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, target)
    finally:
        if temporary.exists():
            temporary.unlink()
