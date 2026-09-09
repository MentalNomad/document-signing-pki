#!/usr/bin/env python3
"""Internal test utility for synthetic PKI publication fixtures only.

Do not use this script to check production stores, copies of production stores,
or deployed production PKI folders/URLs. Use only disposable local test output
or controlled internal test endpoints. It is not a production monitoring tool.
These are usage restrictions, not an automatic production-data detection guard.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from app.crypto import certificate_signature_valid, colon_hex, crl_signature_valid

MAX_FILE_BYTES = 4 * 1024 * 1024
REQUIRED_FILES = {
    "SHA256SUMS",
    "ca/root-ca.cer",
    "ca/root-ca.pem",
    "ca/document-signing-ca.cer",
    "ca/document-signing-ca.pem",
    "ca/chain.pem",
    "crl/root-ca.crl",
    "crl/document-signing-ca.crl",
    "status/revision.txt",
    "status/certificates.json",
}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Internal tests only: verify synthetic PKI fixtures; never use production stores"
    )
    parser.add_argument(
        "--location",
        action="append",
        required=True,
        help="a disposable synthetic publication directory or controlled internal test URL",
    )
    parser.add_argument(
        "--expected-root-fingerprint",
        help="expected Root CA SHA-256 fingerprint, with or without colons",
    )
    parser.add_argument(
        "--warn-days",
        type=int,
        default=14,
        help="return warning status when a CRL expires within this many days",
    )
    arguments = parser.parse_args()
    if arguments.warn_days < 0 or arguments.warn_days > 366:
        parser.error("--warn-days must be between 0 and 366")
    try:
        reports = [check_location(value) for value in arguments.location]
        if arguments.expected_root_fingerprint:
            expected = _compact_fingerprint(arguments.expected_root_fingerprint)
            for report in reports:
                if _compact_fingerprint(report["root_fingerprint"]) != expected:
                    raise ValueError(f"{report['location']}: Root CA fingerprint does not match")
        if len(reports) > 1:
            first = reports[0]
            for report in reports[1:]:
                if report["publication_digest"] != first["publication_digest"]:
                    raise ValueError("publication locations do not contain identical file releases")
                if report["revision"] != first["revision"]:
                    raise ValueError("publication locations report different state revisions")
        warning = False
        now = datetime.now(UTC)
        for report in reports:
            remaining = min(
                (datetime.fromisoformat(report["root_crl_next_update"]) - now).total_seconds(),
                (datetime.fromisoformat(report["issuing_crl_next_update"]) - now).total_seconds(),
            )
            days = remaining / 86400
            report["minimum_crl_days_remaining"] = round(days, 1)
            if days < 0:
                raise ValueError(f"{report['location']}: a CRL is expired")
            if days <= arguments.warn_days:
                warning = True
            print(
                f"{report['location']}: revision={report['revision']} "
                f"root={report['root_fingerprint']} "
                f"minimum-crl-days={days:.1f}"
            )
        if warning:
            print("warning: a CRL is within its renewal window", file=sys.stderr)
            raise SystemExit(2)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None


def check_location(location: str) -> dict[str, str | int]:
    parsed = urlparse(location)
    if parsed.scheme and parsed.scheme not in {"http", "https"}:
        raise ValueError(f"unsupported publication URL scheme: {parsed.scheme}")
    if parsed.scheme:
        base = location.rstrip("/") + "/"
        sums = _fetch(base, "SHA256SUMS")
        files = {"SHA256SUMS": sums}
        names = _parse_checksums(sums)
        for name in names:
            files[name] = _fetch(base, name)
    else:
        root = Path(location).resolve()
        if not root.is_dir():
            raise ValueError(f"publication directory does not exist: {root}")
        files = {
            path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob("*")
            if path.is_file()
        }
    return _verify_files(location, files)


def _fetch(base: str, name: str) -> bytes:
    url = urljoin(base, name)
    request = Request(  # noqa: S310 - scheme is allow-listed above
        url, headers={"Accept": "application/octet-stream"}
    )
    with urlopen(request, timeout=15) as response:  # noqa: S310 - scheme is allow-listed above
        data = response.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"published file exceeds the {MAX_FILE_BYTES}-byte limit: {name}")
    return data


def _parse_checksums(data: bytes) -> set[str]:
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("SHA256SUMS is not ASCII text") from exc
    names = set()
    for line in lines:
        if not line.strip():
            continue
        try:
            digest, name = line.split(maxsplit=1)
        except ValueError as exc:
            raise ValueError("SHA256SUMS contains a malformed line") from exc
        name = name.removeprefix("./")
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise ValueError("SHA256SUMS contains an invalid digest")
        if not name or name.startswith("/") or ".." in Path(name).parts or name in names:
            raise ValueError("SHA256SUMS contains an unsafe or duplicate path")
        names.add(name)
    return names


def _verify_files(location: str, files: dict[str, bytes]) -> dict[str, str | int]:
    missing = REQUIRED_FILES - set(files)
    if missing:
        raise ValueError(f"{location}: missing " + ", ".join(sorted(missing)))
    names = _parse_checksums(files["SHA256SUMS"])
    if names != set(files) - {"SHA256SUMS"}:
        raise ValueError(f"{location}: SHA256SUMS does not cover the complete release")
    checksums = {}
    for line in files["SHA256SUMS"].decode("ascii").splitlines():
        if line.strip():
            digest, name = line.split(maxsplit=1)
            checksums[name.removeprefix("./")] = digest
    for name in names:
        digest = checksums[name]
        if hashlib.sha256(files[name]).hexdigest() != digest:
            raise ValueError(f"{location}: checksum mismatch for {name}")
    try:
        root = x509.load_der_x509_certificate(files["ca/root-ca.cer"])
        issuing = x509.load_der_x509_certificate(files["ca/document-signing-ca.cer"])
        root_pem = x509.load_pem_x509_certificate(files["ca/root-ca.pem"])
        issuing_pem = x509.load_pem_x509_certificate(files["ca/document-signing-ca.pem"])
        root_crl = x509.load_der_x509_crl(files["crl/root-ca.crl"])
        issuing_crl = x509.load_der_x509_crl(files["crl/document-signing-ca.crl"])
        revision = int(files["status/revision.txt"].decode("ascii").strip())
    except (KeyError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"{location}: public cryptographic files are malformed") from exc
    if not certificate_signature_valid(root, root) or not certificate_signature_valid(
        issuing, root
    ):
        raise ValueError(f"{location}: CA certificate signature verification failed")
    if root.public_bytes(serialization.Encoding.DER) != root_pem.public_bytes(
        serialization.Encoding.DER
    ):
        raise ValueError(f"{location}: Root CA DER/PEM files do not match")
    if issuing.public_bytes(serialization.Encoding.DER) != issuing_pem.public_bytes(
        serialization.Encoding.DER
    ):
        raise ValueError(f"{location}: Issuing CA DER/PEM files do not match")
    chain_parts = files["ca/chain.pem"].split(b"-----END CERTIFICATE-----")
    chain_certs = [
        x509.load_pem_x509_certificate(part + b"-----END CERTIFICATE-----")
        for part in chain_parts
        if b"-----BEGIN CERTIFICATE-----" in part
    ]
    if [cert.public_bytes(serialization.Encoding.DER) for cert in chain_certs] != [
        issuing.public_bytes(serialization.Encoding.DER),
        root.public_bytes(serialization.Encoding.DER),
    ]:
        raise ValueError(f"{location}: CA chain order is invalid")
    if not crl_signature_valid(root_crl, root) or not crl_signature_valid(issuing_crl, issuing):
        raise ValueError(f"{location}: CRL signature verification failed")
    for name, data in files.items():
        if not name.startswith("certs/") or not name.endswith(".cer"):
            continue
        certificate = x509.load_der_x509_certificate(data)
        if not certificate_signature_valid(certificate, issuing):
            raise ValueError(f"{location}: signer signature verification failed for {name}")
    return {
        "location": location,
        "revision": revision,
        "root_fingerprint": colon_hex(root.fingerprint(hashes.SHA256())),
        "root_crl_next_update": root_crl.next_update_utc.isoformat(),
        "issuing_crl_next_update": issuing_crl.next_update_utc.isoformat(),
        "publication_digest": hashlib.sha256(
            "".join(
                f"{name}:{hashlib.sha256(files[name]).hexdigest()}\n" for name in sorted(names)
            ).encode("ascii")
        ).hexdigest(),
    }


def _compact_fingerprint(value: str) -> str:
    return value.replace(":", "").upper()


if __name__ == "__main__":
    main()
