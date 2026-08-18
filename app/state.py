from __future__ import annotations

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
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.path = self.root / "state.json"
        self.audit_path = self.root / "audit.jsonl"
        self.lock_path = self.root / ".operation.lock"
        self._thread_lock = threading.RLock()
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
        return state

    def create(self, state: dict[str, Any]) -> dict[str, Any]:
        if self.path.exists():
            raise StateError("PKI store is already initialized")
        return self.save(state)

    def save(self, state: dict[str, Any]) -> dict[str, Any]:
        candidate = copy.deepcopy(state)
        candidate["checksum_sha256"] = checksum(candidate)
        validate_state(candidate)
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
        for line in self.audit_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                events.append(
                    {
                        "occurred_at": "unknown",
                        "operation": "malformed_audit_line",
                        "result": "warning",
                        "revision": None,
                    }
                )
        return list(reversed(events[-min(limit, 500) :]))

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


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def validate_state(state: dict[str, Any]) -> None:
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
    ids = [item.get("id") for item in certificates]
    if len(ids) != len(set(ids)) or any(not isinstance(value, int) for value in ids):
        raise StateError("certificate IDs are not unique integers")
    fingerprints = [item.get("fingerprint_sha256") for item in certificates]
    filenames = [item.get("filename_stem") for item in certificates]
    issuer_serials = [
        (item.get("issuer_fingerprint"), item.get("serial_hex")) for item in certificates
    ]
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

    cert_ids = set(ids)
    for item in state["revocations"]:
        if item.get("certificate_id") not in cert_ids:
            raise StateError("revocation refers to an unknown certificate")
        cert = next(cert for cert in certificates if cert["id"] == item["certificate_id"])
        if cert["role"] != "signer":
            raise StateError("normal state cannot mark a CA certificate revoked")
    revoked_ids = [item["certificate_id"] for item in state["revocations"]]
    if len(revoked_ids) != len(set(revoked_ids)):
        raise StateError("a certificate is revoked more than once")

    crl_ids = [item.get("id") for item in state["crls"]]
    if len(crl_ids) != len(set(crl_ids)):
        raise StateError("CRL IDs are not unique")
    issuer_numbers = [
        (item.get("issuer_certificate_id"), item.get("crl_number")) for item in state["crls"]
    ]
    if len(issuer_numbers) != len(set(issuer_numbers)):
        raise StateError("issuer/CRL-number pairs are not unique")
    for item in state["crls"]:
        if item.get("issuer_certificate_id") not in cert_ids:
            raise StateError("CRL refers to an unknown issuer")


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
