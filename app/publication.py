from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization

from app.crypto import certificate_from_record, compromised_signers

TRANSACTION_BACKUP_PREFIX = ".maintenance-backup-"


class PublicationError(RuntimeError):
    """Raised when a public-only publication invariant is violated."""


PRIVATE_KEY_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
)


class PublicationBuilder:
    def __init__(self, public_root: Path, state_root: Path):
        self.public_root = public_root.resolve()
        self.state_root = state_root.resolve()
        if self.public_root == self.state_root:
            raise PublicationError("public and state roots must be separate")
        if (
            self.public_root in self.state_root.parents
            or self.state_root in self.public_root.parents
        ):
            raise PublicationError("public and state roots must not overlap")

    def rebuild(self, state: dict[str, Any]) -> None:
        self._assert_public_tree_safe()
        config = state["store_config"]
        certificates = _certificates_with_status(state)
        if not certificates:
            raise PublicationError("cannot publish an empty certificate store")
        crls = _current_crls(state)

        for directory in ("ca", "certs", "certs/archive", "crl", "policy", "status"):
            (self.public_root / directory).mkdir(mode=0o755, parents=True, exist_ok=True)

        root = _one_role(certificates, "root_ca")
        issuing = _one_role(certificates, "issuing_ca")
        root_cert = certificate_from_record(root)
        issuing_cert = certificate_from_record(issuing)
        self._write("ca/root-ca.cer", root_cert.public_bytes(serialization.Encoding.DER))
        self._write("ca/root-ca.pem", root_cert.public_bytes(serialization.Encoding.PEM))
        self._write(
            "ca/document-signing-ca.cer",
            issuing_cert.public_bytes(serialization.Encoding.DER),
        )
        self._write(
            "ca/document-signing-ca.pem",
            issuing_cert.public_bytes(serialization.Encoding.PEM),
        )
        self._write(
            "ca/chain.pem",
            issuing_cert.public_bytes(serialization.Encoding.PEM)
            + root_cert.public_bytes(serialization.Encoding.PEM),
        )

        for certificate in certificates:
            if certificate["role"] != "signer":
                continue
            parsed = certificate_from_record(certificate)
            stem = certificate["filename_stem"]
            self._write(f"certs/{stem}.cer", parsed.public_bytes(serialization.Encoding.DER))
            self._write(f"certs/{stem}.pem", parsed.public_bytes(serialization.Encoding.PEM))

        for crl in crls:
            issuer = next(
                item for item in certificates if item["id"] == crl["issuer_certificate_id"]
            )
            filename = "root-ca.crl" if issuer["role"] == "root_ca" else "document-signing-ca.crl"
            self._write(f"crl/{filename}", base64.b64decode(crl["crl_der_b64"], validate=True))

        self._write("policy/cps.html", _cps_html(config).encode("utf-8"))
        self._write("status/certificates.json", _status_json(certificates).encode("utf-8"))
        self._write("status/revision.txt", f"{state['revision']}\n".encode("ascii"))
        self._write("fingerprints.txt", _fingerprints(certificates).encode("utf-8"))
        self._write("index.html", _index_html(config, certificates).encode("utf-8"))
        self._assert_public_tree_safe()
        self._write_checksums()
        self._write_openssl_snapshot(state, certificates)

    def _assert_public_tree_safe(self) -> None:
        if not self.public_root.exists():
            return
        for path in self.public_root.rglob("*"):
            if not path.is_file():
                continue
            lower = path.name.lower()
            if path.suffix.lower() in {".key", ".p12", ".pfx"} or lower.endswith(".key.pem"):
                raise PublicationError(
                    f"forbidden secret-file extension exists in public tree: {path.name}"
                )
            if any(marker in path.read_bytes() for marker in PRIVATE_KEY_MARKERS):
                raise PublicationError(f"private-key marker exists in public tree: {path.name}")

    def _write(self, relative: str, data: bytes) -> None:
        if any(marker in data for marker in PRIVATE_KEY_MARKERS):
            raise PublicationError("refusing to write private-key material to the public tree")
        target = (self.public_root / relative).resolve()
        if self.public_root not in target.parents:
            raise PublicationError("publication path escaped the configured public root")
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        _atomic_write(target, data, mode=0o644)

    def _write_checksums(self) -> None:
        lines = []
        for path in sorted(self.public_root.rglob("*")):
            if not path.is_file() or path.name == "SHA256SUMS" or ".tmp" in path.name:
                continue
            relative = path.relative_to(self.public_root).as_posix()
            if any(part.startswith(TRANSACTION_BACKUP_PREFIX) for part in Path(relative).parts):
                continue
            lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{relative}")
        self._write("SHA256SUMS", ("\n".join(lines) + "\n").encode("ascii"))

    def _write_openssl_snapshot(
        self,
        state: dict[str, Any],
        certificates: list[dict[str, Any]],
    ) -> None:
        export = self.state_root / "openssl-export"
        export.mkdir(mode=0o700, parents=True, exist_ok=True)
        signer_rows = []
        for cert in certificates:
            if cert["role"] != "signer":
                continue
            marker = "R" if cert.get("revoked_at") else "V"
            expiry = datetime.fromisoformat(cert["not_after"]).strftime("%y%m%d%H%M%SZ")
            revoked = ""
            if cert.get("revoked_at"):
                revoked = datetime.fromisoformat(cert["revoked_at"]).strftime("%y%m%d%H%M%SZ")
                revoked += f",{cert['revocation_reason']}"
            subject = certificate_from_record(cert).subject.rfc4514_string()
            signer_rows.append(
                "\t".join([marker, expiry, revoked, cert["serial_hex"], "unknown", subject])
            )
        issuing_state = state["ca_state"]["issuing_ca"]
        _atomic_write(export / "index.txt", ("\n".join(signer_rows) + "\n").encode(), 0o600)
        _atomic_write(export / "serial", f"{issuing_state['next_serial']:X}\n".encode(), 0o600)
        _atomic_write(
            export / "crlnumber",
            f"{issuing_state['next_crl_number']:X}\n".encode(),
            0o600,
        )


def derived_status(certificate: dict[str, Any], *, expiring_days: int = 60) -> str:
    if certificate.get("revoked_at"):
        return "revoked"
    if certificate.get("compromised_key"):
        return "compromised key"
    now = datetime.now(UTC)
    try:
        not_after = datetime.fromisoformat(certificate["not_after"])
    except (KeyError, ValueError, TypeError):
        return "malformed/unknown"
    remaining = (not_after - now).days
    if remaining < 0:
        return "expired"
    if remaining <= expiring_days:
        return "expiring soon"
    return "valid"


def expected_status_json(state: dict[str, Any]) -> bytes:
    return _status_json(_certificates_with_status(state)).encode("utf-8")


def _certificates_with_status(state: dict[str, Any]) -> list[dict[str, Any]]:
    revocations = {item["certificate_id"]: item for item in state["revocations"]}
    compromised = compromised_signers(state)
    output = []
    for source in state["certificates"]:
        cert = dict(source)
        cert["compromised_key"] = cert["id"] in compromised
        revocation = revocations.get(cert["id"])
        cert["revoked_at"] = revocation["revoked_at"] if revocation else None
        cert["revocation_reason"] = revocation["reason"] if revocation else None
        output.append(cert)
    output.sort(
        key=lambda item: ({"root_ca": 0, "issuing_ca": 1, "signer": 2}[item["role"]], item["id"])
    )
    return output


def _current_crls(state: dict[str, Any]) -> list[dict[str, Any]]:
    current: dict[int, dict[str, Any]] = {}
    for crl in state["crls"]:
        prior = current.get(crl["issuer_certificate_id"])
        if prior is None or crl["crl_number"] > prior["crl_number"]:
            current[crl["issuer_certificate_id"]] = crl
    return [current[key] for key in sorted(current)]


def _one_role(certificates: list[dict[str, Any]], role: str) -> dict[str, Any]:
    matches = [item for item in certificates if item["role"] == role]
    if len(matches) != 1:
        raise PublicationError(f"expected exactly one {role} certificate")
    return matches[0]


def _status_json(certificates: list[dict[str, Any]]) -> str:
    records = []
    for cert in certificates:
        records.append(
            {
                "role": cert["role"],
                "signer_role": cert["signer_role"],
                "common_name": cert["common_name"],
                "email": cert["email"],
                "organization": cert["organization"],
                "organizational_unit": cert["organizational_unit"],
                "serial": cert["serial_hex"],
                "fingerprint_sha256": cert["fingerprint_sha256"],
                "subject_key_identifier": cert["subject_key_identifier"],
                "issuer": cert["issuer"],
                "issuer_fingerprint": cert["issuer_fingerprint"],
                "not_before": cert["not_before"],
                "not_after": cert["not_after"],
                "status": derived_status(cert),
                "revoked_at": cert["revoked_at"],
                "revocation_reason": cert["revocation_reason"],
            }
        )
    return json.dumps({"schema": 1, "certificates": records}, indent=2, sort_keys=True) + "\n"


def _fingerprints(certificates: list[dict[str, Any]]) -> str:
    lines = []
    for cert in certificates:
        lines.extend(
            [
                f"{cert['role'].upper()} - {cert['common_name']}",
                f"Serial={cert['serial_hex']}",
                f"SHA256 Fingerprint={cert['fingerprint_sha256']}",
                "",
            ]
        )
    return "\n".join(lines)


def _cps_html(config: dict[str, Any]) -> str:
    organization = html.escape(config["organization"])
    contact = html.escape(config["contact_email"])
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{organization} Certificate Practice Statement</title></head>
<body><h1>{organization} Certificate Practice Statement</h1>
<p>This private organizational PKI authenticates authorized officers who digitally sign official organizational documents.</p>
<ul><li>The Root CA is maintained offline.</li><li>The Document Signing CA issues credentials only after authorization and identity verification.</li><li>Private signing keys must remain under the named officer's control.</li><li>Credentials are revoked after compromise, loss, departure, or withdrawal of signing authority.</li><li>External reliance is subject to recipient policy; this private CA is not automatically trusted.</li></ul>
<p>PKI contact: {contact}</p></body></html>
"""


def _index_html(config: dict[str, Any], certificates: list[dict[str, Any]]) -> str:
    organization = html.escape(config["organization"])
    primary = html.escape(config["primary_host"])
    backup = html.escape(config["backup_host"])
    location = (
        f"Configured publication hosts: <code>{primary}</code> and <code>{backup}</code>."
        if backup
        else f"Configured publication host: <code>{primary}</code>."
    )
    signer_rows = []
    for cert in certificates:
        if cert["role"] != "signer":
            continue
        signer_rows.append(
            "<tr>"
            f"<td>{html.escape(cert['common_name'])}</td>"
            f"<td>{html.escape(cert['signer_role'] or cert['organizational_unit'] or 'Signer')}</td>"
            f"<td><code>{cert['serial_hex']}</code></td>"
            f"<td>{derived_status(cert)}</td>"
            f'<td><a href="certs/{cert["filename_stem"]}.cer">DER</a> | '
            f'<a href="certs/{cert["filename_stem"]}.pem">PEM</a></td>'
            "</tr>"
        )
    root = _one_role(certificates, "root_ca")
    issuing = _one_role(certificates, "issuing_ca")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{organization} Public Key Infrastructure</title>
<style>body{{max-width:980px;margin:2rem auto;padding:0 1rem;font:16px/1.5 system-ui,sans-serif}}code{{overflow-wrap:anywhere}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #aaa;padding:.55rem;text-align:left}}.warning{{padding:1rem;border:2px solid #8b5e00;background:#fff8e6}}</style></head>
<body><h1>{organization} Public Key Infrastructure</h1>
<div class="warning"><strong>Trust notice:</strong> This is a private organizational CA. Recipients must independently establish trust in the Root CA and the signer's authority.</div>
<h2>Root CA</h2><p><a href="ca/root-ca.cer">DER</a> | <a href="ca/root-ca.pem">PEM</a></p><p><code>{root["fingerprint_sha256"]}</code></p>
<h2>Document Signing Issuing CA</h2><p><a href="ca/document-signing-ca.cer">DER</a> | <a href="ca/document-signing-ca.pem">PEM</a></p><p><code>{issuing["fingerprint_sha256"]}</code></p>
<h2>Signer certificates</h2><table><thead><tr><th>Name</th><th>Role</th><th>Serial</th><th>Status</th><th>Certificate</th></tr></thead><tbody>{"".join(signer_rows)}</tbody></table>
<h2>Revocation</h2><ul><li><a href="crl/root-ca.crl">Root CA CRL</a></li><li><a href="crl/document-signing-ca.crl">Document Signing CA CRL</a></li></ul>
<h2>Verification data</h2><ul><li><a href="policy/cps.html">Certificate Practice Statement</a></li><li><a href="fingerprints.txt">Fingerprints</a></li><li><a href="SHA256SUMS">Checksums</a></li><li><a href="status/certificates.json">Status JSON</a></li></ul>
<p>{location}</p></body></html>
"""


def _atomic_write(target: Path, data: bytes, mode: int) -> None:
    if any(marker in data for marker in PRIVATE_KEY_MARKERS):
        raise PublicationError("refusing to persist private-key material")
    temporary = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as handle:
            os.chmod(temporary, mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        if temporary.exists():
            temporary.unlink()
