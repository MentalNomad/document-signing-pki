from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from app.crypto import (
    certificate_from_record,
    certificate_signature_valid,
    colon_hex,
    crl_signature_valid,
    revocation_reason,
)

SCHEMA_VERSION = 1
PRIVATE_KEY_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
)


class StateError(RuntimeError):
    """Raised for corrupt, inconsistent, or unsafe persistent state."""


class StateStore:
    def __init__(self, root: Path, *, expected_test_mode: bool | None = None):
        self.root = root.resolve()
        self.path = self.root / "state.json"
        self.audit_path = self.root / "audit.jsonl"
        self.lock_path = self.root / ".operation.lock"
        self._thread_lock = threading.RLock()
        self.expected_test_mode = expected_test_mode
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)

    @property
    def exists(self) -> bool:
        return self.path.is_file()

    def load(self) -> dict[str, Any]:
        if not self.path.is_file():
            raise StateError("PKI store has not been initialized")
        raw = self.path.read_bytes()
        _reject_private_material(raw)
        try:
            state = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StateError("state.json is not valid UTF-8 JSON") from exc
        if state.get("checksum_sha256") != checksum(state):
            raise StateError("state.json checksum validation failed")
        validate_state(state)
        validate_state_cryptography(state)
        self._validate_environment(state)
        return state

    def create(self, state: dict[str, Any]) -> dict[str, Any]:
        if self.path.exists():
            raise StateError("PKI store is already initialized")
        return self.save(state)

    def save(self, state: dict[str, Any], *, allow_restore: bool = False) -> dict[str, Any]:
        candidate = copy.deepcopy(state)
        previous = self.load() if self.path.is_file() else None
        _prepare_continuity(candidate, previous=previous, allow_restore=allow_restore)
        candidate["checksum_sha256"] = checksum(candidate)
        validate_state(candidate)
        validate_state_cryptography(candidate)
        self._validate_environment(candidate)
        serialized = canonical_json(candidate) + b"\n"
        _reject_private_material(serialized)
        temporary = self.root / f".state.{uuid.uuid4().hex}.tmp"
        try:
            with temporary.open("xb") as handle:
                os.chmod(temporary, 0o600)
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
            _fsync_directory(self.root)
        finally:
            if temporary.exists():
                temporary.unlink()
        return candidate

    def _validate_environment(self, state: dict[str, Any]) -> None:
        if self.expected_test_mode is None:
            return
        if state["store_config"].get("test_mode") is not self.expected_test_mode:
            raise StateError("state test-mode identity does not match this application profile")

    def append_audit(
        self,
        *,
        operation: str,
        result: str,
        revision: int,
        actor: str = "local-admin",
        certificate_fingerprint: str | None = None,
        certificate_serial: str | None = None,
        details: dict[str, str | int | bool | None] | None = None,
    ) -> None:
        allowed = {"profile", "count", "reason", "crl_number", "test_mode", "supersedes"}
        event = {
            "actor": actor,
            "certificate_fingerprint": certificate_fingerprint,
            "certificate_serial": certificate_serial,
            "details": {key: value for key, value in (details or {}).items() if key in allowed},
            "occurred_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
            "operation": operation,
            "result": result,
            "revision": revision,
        }
        data = canonical_json(event) + b"\n"
        _reject_private_material(data)
        with self.audit_path.open("ab") as handle:
            os.chmod(self.audit_path, 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

    def read_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        events = []
        for line in self.audit_path.read_bytes().splitlines():
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except (UnicodeDecodeError, json.JSONDecodeError):
                events.append(
                    {
                        "occurred_at": "unknown",
                        "operation": "malformed_audit_line",
                        "result": "warning",
                        "revision": None,
                    }
                )
                continue
            if not isinstance(event, dict):
                events.append(
                    {
                        "occurred_at": "unknown",
                        "operation": "malformed_audit_line",
                        "result": "warning",
                        "revision": None,
                    }
                )
                continue
            events.append(event)
        return list(reversed(events[-min(limit, 500) :]))

    def audit_health(self, current_revision: int) -> dict[str, Any]:
        if not self.audit_path.exists():
            return {
                "healthy": False,
                "event_count": 0,
                "missing_revisions": list(range(1, current_revision + 1)),
                "out_of_order": False,
                "malformed_lines": 0,
            }
        revisions: list[int] = []
        malformed_lines = 0
        for line in self.audit_path.read_bytes().splitlines():
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    malformed_lines += 1
                    continue
                revision = event.get("revision")
                if type(revision) is not int or revision < 1:
                    malformed_lines += 1
                    continue
                revisions.append(revision)
            except (UnicodeDecodeError, json.JSONDecodeError):
                malformed_lines += 1
        missing = [
            revision for revision in range(1, current_revision + 1) if revision not in revisions
        ]
        out_of_order = any(
            left > right for left, right in zip(revisions, revisions[1:], strict=False)
        )
        return {
            "healthy": not missing and not out_of_order and not malformed_lines,
            "event_count": len(revisions),
            "missing_revisions": missing,
            "out_of_order": out_of_order,
            "malformed_lines": malformed_lines,
        }

    @contextmanager
    def operation_lock(self) -> Iterator[None]:
        with self._thread_lock, self.lock_path.open("a+b") as handle:
            os.chmod(self.lock_path, 0o600)
            try:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            except ImportError:
                fcntl = None
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def new_state(store_config: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "revision": 1,
        "checksum_sha256": "",
        "publication_revision": 0,
        "store_config": copy.deepcopy(store_config),
        "next_ids": {"certificate": 1, "crl": 1},
        "ca_state": {},
        "certificates": [],
        "crls": [],
        "revocations": [],
    }


def checksum(state: dict[str, Any]) -> str:
    payload = copy.deepcopy(state)
    payload.pop("checksum_sha256", None)
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def semantic_checkpoint(state: dict[str, Any]) -> str:
    """Hash authoritative PKI state while excluding derived publication bookkeeping."""
    payload = copy.deepcopy(state)
    payload.pop("checksum_sha256", None)
    payload.pop("publication_revision", None)
    payload.pop("continuity", None)
    return hashlib.sha256(canonical_json(payload)).hexdigest()


def pki_id(state: dict[str, Any]) -> str:
    roots = [row for row in state.get("certificates", []) if row.get("role") == "root_ca"]
    if len(roots) != 1 or not isinstance(roots[0].get("fingerprint_sha256"), str):
        raise StateError("state does not contain a unique Root CA identity")
    return roots[0]["fingerprint_sha256"]


def current_checkpoint(state: dict[str, Any]) -> dict[str, Any]:
    return {
        "revision": state["revision"],
        "semantic_sha256": semantic_checkpoint(state),
    }


def _prepare_continuity(
    candidate: dict[str, Any],
    *,
    previous: dict[str, Any] | None,
    allow_restore: bool,
) -> None:
    if allow_restore:
        if "continuity" not in candidate:
            candidate["continuity"] = {
                "pki_id": pki_id(candidate),
                "checkpoints": [current_checkpoint(candidate)],
            }
        return

    if previous is None:
        candidate["continuity"] = {
            "pki_id": pki_id(candidate),
            "checkpoints": [current_checkpoint(candidate)],
        }
        return

    prior_revision = previous["revision"]
    candidate_revision = candidate.get("revision")
    if candidate_revision == prior_revision:
        if semantic_checkpoint(candidate) != semantic_checkpoint(previous):
            raise StateError("same-revision save would change authoritative PKI state")
        candidate["continuity"] = copy.deepcopy(
            previous.get("continuity")
            or {
                "pki_id": pki_id(previous),
                "checkpoints": [current_checkpoint(previous)],
            }
        )
        return
    if candidate_revision != prior_revision + 1:
        raise StateError("normal state mutations must advance exactly one revision")

    previous_continuity = previous.get("continuity") or {
        "pki_id": pki_id(previous),
        "checkpoints": [current_checkpoint(previous)],
    }
    supplied_continuity = candidate.get("continuity")
    if supplied_continuity is not None and supplied_continuity != previous.get("continuity"):
        raise StateError("state continuity history changed outside normal mutation")
    candidate["continuity"] = copy.deepcopy(previous_continuity)
    candidate["continuity"]["checkpoints"].append(current_checkpoint(candidate))


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def validate_state(state: dict[str, Any]) -> None:
    if not isinstance(state, dict):
        raise StateError("state must be a JSON object")
    if state.get("schema_version") != SCHEMA_VERSION:
        raise StateError("unsupported state schema version")
    revision = state.get("revision")
    if not isinstance(revision, int) or revision < 1:
        raise StateError("state revision must be a positive integer")
    publication_revision = state.get("publication_revision")
    if not isinstance(publication_revision, int) or not 0 <= publication_revision <= revision:
        raise StateError("publication revision is invalid")
    if not isinstance(state.get("store_config"), dict):
        raise StateError("store configuration is missing")
    config = state["store_config"]
    if config.get("profile_version") != 1:
        raise StateError("unsupported PKI profile version")
    if not isinstance(config.get("test_mode"), bool):
        raise StateError("store test-mode identity is invalid")
    if not isinstance(state.get("ca_state"), dict):
        raise StateError("CA state is missing")
    for key in ("certificates", "crls", "revocations"):
        if not isinstance(state.get(key), list):
            raise StateError(f"{key} must be a list")
    next_ids = state.get("next_ids")
    if not isinstance(next_ids, dict) or any(
        not isinstance(next_ids.get(key), int) or next_ids[key] < 1
        for key in ("certificate", "crl")
    ):
        raise StateError("next_ids is invalid")

    certificates = state["certificates"]
    if not certificates or any(not isinstance(item, dict) for item in certificates):
        raise StateError("certificates must contain certificate objects")
    ids = [item.get("id") for item in certificates]
    if any(type(value) is not int or value < 1 for value in ids):
        raise StateError("certificate IDs are not unique integers")
    if len(ids) != len(set(ids)):
        raise StateError("certificate IDs are not unique integers")
    fingerprints = [item.get("fingerprint_sha256") for item in certificates]
    filenames = [item.get("filename_stem") for item in certificates]
    issuer_serials = [
        (item.get("issuer_fingerprint"), item.get("serial_hex")) for item in certificates
    ]
    if any(not isinstance(value, str) for value in fingerprints):
        raise StateError("certificate fingerprints are invalid")
    if any(not isinstance(value, str) for value in filenames):
        raise StateError("certificate filenames are invalid")
    if any(
        not isinstance(issuer, str) or not isinstance(serial, str)
        for issuer, serial in issuer_serials
    ):
        raise StateError("certificate issuer/serial metadata is invalid")
    if len(fingerprints) != len(set(fingerprints)):
        raise StateError("certificate fingerprints are not unique")
    if len(filenames) != len(set(filenames)):
        raise StateError("certificate filenames are not unique")
    if len(issuer_serials) != len(set(issuer_serials)):
        raise StateError("issuer/serial pairs are not unique")
    valid_roles = {"root_ca", "issuing_ca", "signer"}
    if any(item.get("role") not in valid_roles for item in certificates):
        raise StateError("certificate role is invalid")
    if certificates:
        if sum(item["role"] == "root_ca" for item in certificates) != 1:
            raise StateError("state must contain exactly one Root CA")
        if sum(item["role"] == "issuing_ca" for item in certificates) != 1:
            raise StateError("state must contain exactly one Issuing CA")
        if set(state["ca_state"]) != {"root_ca", "issuing_ca"}:
            raise StateError("CA counters must exist for Root and Issuing CAs")
        for role in ("root_ca", "issuing_ca"):
            counters = state["ca_state"][role]
            if not isinstance(counters, dict):
                raise StateError(f"{role} counters are invalid")
            if any(
                not isinstance(counters.get(field), int) or counters[field] < 1
                for field in (
                    "certificate_id",
                    "next_serial",
                    "next_crl_number",
                    "crl_validity_days",
                )
            ):
                raise StateError(f"{role} counters are invalid")
            ca = next(item for item in certificates if item["role"] == role)
            if counters["certificate_id"] != ca["id"]:
                raise StateError(f"{role} counter certificate reference is invalid")

    cert_ids = set(ids)
    if any(not isinstance(item, dict) for item in state["revocations"]):
        raise StateError("revocations must contain revocation objects")
    for item in state["revocations"]:
        if type(item.get("certificate_id")) is not int or item["certificate_id"] < 1:
            raise StateError("revocation certificate ID is invalid")
        if item.get("certificate_id") not in cert_ids:
            raise StateError("revocation refers to an unknown certificate")
        cert = next(cert for cert in certificates if cert["id"] == item["certificate_id"])
        if cert["role"] != "signer":
            raise StateError("normal state cannot mark a CA certificate revoked")
        if not isinstance(item.get("revoked_at"), str):
            raise StateError("revocation date is invalid")
        try:
            revoked_at = datetime.fromisoformat(item["revoked_at"])
        except ValueError as exc:
            raise StateError("revocation date is invalid") from exc
        if revoked_at.tzinfo is None:
            raise StateError("revocation date must include a UTC offset")
        if not isinstance(item.get("reason"), str):
            raise StateError("revocation reason is invalid")
        try:
            revocation_reason(item["reason"])
        except ValueError as exc:
            raise StateError("revocation reason is invalid") from exc
        if not isinstance(item.get("first_crl_number"), int) or item["first_crl_number"] < 1:
            raise StateError("revocation CRL number is invalid")
    revoked_ids = [item["certificate_id"] for item in state["revocations"]]
    if len(revoked_ids) != len(set(revoked_ids)):
        raise StateError("a certificate is revoked more than once")

    if any(not isinstance(item, dict) for item in state["crls"]):
        raise StateError("crls must contain CRL objects")
    crl_ids = [item.get("id") for item in state["crls"]]
    if any(type(value) is not int or value < 1 for value in crl_ids):
        raise StateError("CRL IDs are invalid")
    if len(crl_ids) != len(set(crl_ids)):
        raise StateError("CRL IDs are not unique")
    issuer_numbers = [
        (item.get("issuer_certificate_id"), item.get("crl_number")) for item in state["crls"]
    ]
    if any(
        type(issuer) is not int or issuer < 1 or type(number) is not int or number < 1
        for issuer, number in issuer_numbers
    ):
        raise StateError("CRL metadata is invalid")
    if len(issuer_numbers) != len(set(issuer_numbers)):
        raise StateError("issuer/CRL-number pairs are not unique")
    for item in state["crls"]:
        if item.get("issuer_certificate_id") not in cert_ids:
            raise StateError("CRL refers to an unknown issuer")
        if not isinstance(item.get("crl_number"), int) or item["crl_number"] < 1:
            raise StateError("CRL number is invalid")

    if certificates:
        for role in ("root_ca", "issuing_ca"):
            counters = state["ca_state"][role]
            ca = next(item for item in certificates if item["role"] == role)
            issuer_crls = [
                item for item in state["crls"] if item["issuer_certificate_id"] == ca["id"]
            ]
            if issuer_crls and counters["next_crl_number"] <= max(
                item["crl_number"] for item in issuer_crls
            ):
                raise StateError(f"{role} CRL counter is not ahead of history")
            if role == "issuing_ca":
                try:
                    issued_serials = [
                        int(item["serial_hex"], 16)
                        for item in certificates
                        if item["role"] == "signer"
                    ]
                except (TypeError, ValueError) as exc:
                    raise StateError("certificate serial is invalid") from exc
                if issued_serials and counters["next_serial"] <= max(issued_serials):
                    raise StateError("Issuing CA serial counter is not ahead of certificates")

    continuity = state.get("continuity")
    if continuity is not None:
        if not isinstance(continuity, dict) or continuity.get("pki_id") != pki_id(state):
            raise StateError("state continuity PKI identity is invalid")
        checkpoints = continuity.get("checkpoints")
        if not isinstance(checkpoints, list) or not checkpoints:
            raise StateError("state continuity checkpoints are missing")
        revisions = []
        for checkpoint in checkpoints:
            if not isinstance(checkpoint, dict):
                raise StateError("state continuity checkpoint is invalid")
            checkpoint_revision = checkpoint.get("revision")
            checkpoint_digest = checkpoint.get("semantic_sha256")
            if not isinstance(checkpoint_revision, int) or checkpoint_revision < 1:
                raise StateError("state continuity checkpoint revision is invalid")
            if (
                not isinstance(checkpoint_digest, str)
                or len(checkpoint_digest) != 64
                or any(character not in "0123456789abcdef" for character in checkpoint_digest)
            ):
                raise StateError("state continuity checkpoint digest is invalid")
            revisions.append(checkpoint_revision)
        if revisions != sorted(set(revisions)):
            raise StateError("state continuity checkpoint revisions are not strictly increasing")
        if checkpoints[-1] != current_checkpoint(state):
            raise StateError("latest state continuity checkpoint does not match the snapshot")


def validate_state_cryptography(state: dict[str, Any]) -> None:
    """Reparse public objects and verify their recorded relationships."""
    certificates: dict[int, x509.Certificate] = {}
    try:
        for row in state["certificates"]:
            certificate = certificate_from_record(row)
            der = certificate.public_bytes(serialization.Encoding.DER)
            if base64.b64encode(der).decode("ascii") != row["certificate_der_b64"]:
                raise StateError("certificate encoding does not match metadata")
            if colon_hex(certificate.fingerprint(hashes.SHA256())) != row["fingerprint_sha256"]:
                raise StateError("certificate fingerprint does not match metadata")
            if format(certificate.serial_number, "X") != row["serial_hex"]:
                raise StateError("certificate serial does not match metadata")
            expected_metadata = {
                "common_name": _name_value(certificate.subject, NameOID.COMMON_NAME) or "",
                "email": _name_value(certificate.subject, NameOID.EMAIL_ADDRESS),
                "organization": _name_value(certificate.subject, NameOID.ORGANIZATION_NAME) or "",
                "organizational_unit": _name_value(
                    certificate.subject, NameOID.ORGANIZATIONAL_UNIT_NAME
                ),
                "issuer": certificate.issuer.rfc4514_string(),
                "not_before": certificate.not_valid_before_utc.isoformat(),
                "not_after": certificate.not_valid_after_utc.isoformat(),
            }
            ski = certificate.extensions.get_extension_for_class(
                x509.SubjectKeyIdentifier
            ).value.digest
            aki = certificate.extensions.get_extension_for_class(
                x509.AuthorityKeyIdentifier
            ).value.key_identifier
            expected_metadata["subject_key_identifier"] = colon_hex(ski)
            expected_metadata["authority_key_identifier"] = colon_hex(aki) if aki else None
            if any(row.get(key) != value for key, value in expected_metadata.items()):
                raise StateError("certificate subject or validity metadata does not match encoding")
            certificates[row["id"]] = certificate

        root_row = next(row for row in state["certificates"] if row["role"] == "root_ca")
        issuing_row = next(row for row in state["certificates"] if row["role"] == "issuing_ca")
        root = certificates[root_row["id"]]
        issuing = certificates[issuing_row["id"]]
        if not certificate_signature_valid(root, root):
            raise StateError("Root CA certificate signature verification failed")
        if not certificate_signature_valid(issuing, root):
            raise StateError("Issuing CA certificate signature verification failed")
        _validate_certificate_profiles(state, root_row, root, issuing_row, issuing)
        root_ski = root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        issuing_ski = issuing.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
        if (
            root.extensions.get_extension_for_class(
                x509.AuthorityKeyIdentifier
            ).value.key_identifier
            != root_ski
            or issuing.extensions.get_extension_for_class(
                x509.AuthorityKeyIdentifier
            ).value.key_identifier
            != root_ski
        ):
            raise StateError("CA authority key identifiers do not match their issuers")
        expected_issuer = {
            root_row["id"]: colon_hex(root.fingerprint(hashes.SHA256())),
            issuing_row["id"]: colon_hex(root.fingerprint(hashes.SHA256())),
        }
        for row in state["certificates"]:
            if row["role"] == "signer":
                certificate = certificates[row["id"]]
                if not certificate_signature_valid(certificate, issuing):
                    raise StateError("signer certificate signature verification failed")
                _validate_signer_profile(state, row, certificate, issuing)
                if (
                    certificate.extensions.get_extension_for_class(
                        x509.AuthorityKeyIdentifier
                    ).value.key_identifier
                    != issuing_ski
                ):
                    raise StateError("signer authority key identifier does not match issuer")
                expected_issuer[row["id"]] = colon_hex(issuing.fingerprint(hashes.SHA256()))
            if row.get("issuer_fingerprint") != expected_issuer[row["id"]]:
                raise StateError("certificate issuer fingerprint does not match its issuer")

        current_crls: dict[int, tuple[dict[str, Any], x509.CertificateRevocationList]] = {}
        for row in state["crls"]:
            der = base64.b64decode(row["crl_der_b64"], validate=True)
            crl = x509.load_der_x509_crl(der)
            issuer = certificates[row["issuer_certificate_id"]]
            number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
            if number != row["crl_number"]:
                raise StateError("CRL number does not match metadata")
            if crl.last_update_utc.isoformat() != row["this_update"]:
                raise StateError("CRL thisUpdate does not match metadata")
            if crl.next_update_utc.isoformat() != row["next_update"]:
                raise StateError("CRL nextUpdate does not match metadata")
            if not crl_signature_valid(crl, issuer):
                raise StateError("CRL signature verification failed")
            prior = current_crls.get(row["issuer_certificate_id"])
            if prior is None or row["crl_number"] > prior[0]["crl_number"]:
                current_crls[row["issuer_certificate_id"]] = (row, crl)

        issuing_current = current_crls.get(issuing_row["id"])
        root_current = current_crls.get(root_row["id"])
        if root_current is None:
            raise StateError("current Root CA CRL is missing")
        if list(root_current[1]):
            raise StateError("current schema cannot represent Root CA revocations")
        if issuing_current is None:
            raise StateError("current Issuing CA CRL is missing")
        current_revocations = {
            revoked.serial_number: (
                revoked.revocation_date_utc.isoformat(),
                revoked.extensions.get_extension_for_class(x509.CRLReason).value.reason,
            )
            for revoked in issuing_current[1]
        }
        expected_revocations = {}
        for revocation in state["revocations"]:
            certificate = certificates[revocation["certificate_id"]]
            expected_revocations[certificate.serial_number] = (
                datetime.fromisoformat(revocation["revoked_at"]).isoformat(),
                revocation_reason(revocation["reason"]),
            )
            if revocation["first_crl_number"] > issuing_current[0]["crl_number"]:
                raise StateError("revocation refers to a future CRL")
        if current_revocations != expected_revocations:
            raise StateError("current Issuing CA CRL and revocation state do not agree exactly")
    except (KeyError, StopIteration, TypeError, ValueError, x509.ExtensionNotFound) as exc:
        raise StateError("persistent cryptographic object is malformed") from exc


def _name_value(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return values[0].value if values else None


def _validate_certificate_profiles(
    state: dict[str, Any],
    root_row: dict[str, Any],
    root: x509.Certificate,
    issuing_row: dict[str, Any],
    issuing: x509.Certificate,
) -> None:
    config = state["store_config"]
    if root.subject != root.issuer or issuing.issuer != root.subject:
        raise StateError("CA certificate names do not form the expected chain")
    if issuing.not_valid_before_utc < root.not_valid_before_utc:
        raise StateError("Issuing CA validity begins before Root CA validity")
    if issuing.not_valid_after_utc > root.not_valid_after_utc:
        raise StateError("Issuing CA validity exceeds Root CA validity")
    for row, certificate, path_length in (
        (root_row, root, 1),
        (issuing_row, issuing, 0),
    ):
        public_key = certificate.public_key()
        if not hasattr(public_key, "key_size") or public_key.key_size < 2048:
            raise StateError("CA certificate key does not meet the profile minimum")
        basic = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        if not basic.ca or basic.path_length != path_length:
            raise StateError("CA Basic Constraints do not match the profile")
        if (
            not usage.key_cert_sign
            or not usage.crl_sign
            or any(
                (
                    usage.digital_signature,
                    usage.content_commitment,
                    usage.key_encipherment,
                    usage.data_encipherment,
                    usage.key_agreement,
                )
            )
        ):
            raise StateError("CA Key Usage does not match the profile")
        if row["organization"] != config["organization"]:
            raise StateError("CA organization does not match immutable store identity")
        expected_subject = {
            NameOID.COUNTRY_NAME: config["country"],
            NameOID.STATE_OR_PROVINCE_NAME: config["state_or_province"],
            NameOID.LOCALITY_NAME: config["locality"],
            NameOID.ORGANIZATION_NAME: config["organization"],
            NameOID.ORGANIZATIONAL_UNIT_NAME: "Public Key Infrastructure",
            NameOID.COMMON_NAME: (
                config["root_common_name"]
                if row["role"] == "root_ca"
                else config["issuing_common_name"]
            ),
        }
        if any(
            _name_value(certificate.subject, oid) != value
            for oid, value in expected_subject.items()
        ):
            raise StateError("CA subject does not match immutable store identity")
        expected_crl_urls = _publication_urls(config, "crl/root-ca.crl")
        if _crl_urls(certificate) != expected_crl_urls:
            raise StateError("CA CRL distribution points do not match immutable PKI identity")
        if row["role"] == "issuing_ca" and _aia_urls(certificate) != _publication_urls(
            config, "ca/root-ca.cer"
        ):
            raise StateError("Issuing CA AIA does not match immutable PKI identity")
        if row["role"] == "root_ca" and _aia_urls(certificate):
            raise StateError("Root CA must not contain an AIA in the application profile")


def _publication_urls(config: dict[str, Any], path: str) -> set[str]:
    primary, backup = config["primary_host"], config["backup_host"]
    if not isinstance(primary, str) or not primary or not isinstance(backup, str):
        raise StateError("invalid publication host configuration")
    # Earlier setups accepted case variants. Preserve their signed URLs verbatim.
    if primary == backup:
        raise StateError("duplicate publication hosts")
    return {f"http://{host}/{path}" for host in (primary, backup) if host}


def _validate_signer_profile(
    state: dict[str, Any],
    row: dict[str, Any],
    certificate: x509.Certificate,
    issuing: x509.Certificate,
) -> None:
    config = state["store_config"]
    basic = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
    usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    public_key = certificate.public_key()
    if basic.ca or basic.path_length is not None:
        raise StateError("signer Basic Constraints do not match the profile")
    if (
        not usage.digital_signature
        or not usage.content_commitment
        or any(
            (
                usage.key_cert_sign,
                usage.crl_sign,
                usage.key_encipherment,
                usage.data_encipherment,
                usage.key_agreement,
            )
        )
    ):
        raise StateError("signer Key Usage does not match the profile")
    if not hasattr(public_key, "key_size") or public_key.key_size < 2048:
        raise StateError("signer key does not meet the profile minimum")
    if certificate.not_valid_before_utc < issuing.not_valid_before_utc:
        raise StateError("signer validity begins before Issuing CA validity")
    if certificate.not_valid_after_utc > issuing.not_valid_after_utc:
        raise StateError("signer validity exceeds Issuing CA validity")
    expected_subject = {
        NameOID.COUNTRY_NAME: config["country"],
        NameOID.STATE_OR_PROVINCE_NAME: config["state_or_province"],
        NameOID.LOCALITY_NAME: config["locality"],
        NameOID.ORGANIZATION_NAME: config["organization"],
    }
    if any(
        _name_value(certificate.subject, oid) != value for oid, value in expected_subject.items()
    ):
        raise StateError("signer subject does not match immutable store identity")
    expected_aia = _publication_urls(config, "ca/document-signing-ca.cer")
    expected_crl = _publication_urls(config, "crl/document-signing-ca.crl")
    if _aia_urls(certificate) != expected_aia or _crl_urls(certificate) != expected_crl:
        raise StateError("signer publication URLs do not match immutable PKI identity")
    if not isinstance(row.get("signer_role"), str) or not row["signer_role"].strip():
        raise StateError("signer role metadata is missing")


def _aia_urls(certificate: x509.Certificate) -> set[str]:
    try:
        extension = certificate.extensions.get_extension_for_class(
            x509.AuthorityInformationAccess
        ).value
    except x509.ExtensionNotFound:
        return set()
    return {
        item.access_location.value
        for item in extension
        if isinstance(item.access_location, x509.UniformResourceIdentifier)
    }


def _crl_urls(certificate: x509.Certificate) -> set[str]:
    try:
        extension = certificate.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return set()
    return {
        name.value
        for point in extension
        for name in (point.full_name or [])
        if isinstance(name, x509.UniformResourceIdentifier)
    }


def _reject_private_material(data: bytes) -> None:
    if any(marker in data for marker in PRIVATE_KEY_MARKERS):
        raise StateError("refusing to persist private-key material")


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
