from __future__ import annotations

import base64
import json
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtensionOID

from app.config import Settings
from app.crypto import SignerIdentity, certificate_from_record
from app.publication import PublicationError
from app.service import IssueRequest, OperationError, PKIService
from app.state import StateError
from tests.conftest import ISSUING_PASSPHRASE, ROOT_PASSPHRASE


def issue_secretary(service, setup_secrets, *, pfx: bool = True):
    return service.issue_signer(
        IssueRequest(
            signer=SignerIdentity(
                common_name="Edward Example",
                email="secretary@example.test",
                organizational_unit="Corporate Secretary",
                signer_role="Secretary",
            ),
            validity_days=730,
            issuing_key_pem=bytearray(setup_secrets.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(ISSUING_PASSPHRASE.encode()),
            output_key_passphrase=bytearray(b"Signer-Test-Passphrase-2026!"),
            pkcs12_passphrase=(bytearray(b"PFX-Test-Passphrase-2026!") if pfx else None),
        )
    )


def test_initial_profiles_and_publication(initialized_service):
    service, _ = initialized_service
    state = service.store.load()
    root = certificate_from_record(next(c for c in state["certificates"] if c["role"] == "root_ca"))
    issuing = certificate_from_record(
        next(c for c in state["certificates"] if c["role"] == "issuing_ca")
    )

    root_basic = root.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    root_usage = root.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    assert root_basic.ca is True and root_basic.path_length == 1
    assert root_usage.key_cert_sign and root_usage.crl_sign
    assert not root_usage.digital_signature

    issuing_basic = issuing.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    assert issuing_basic.ca is True and issuing_basic.path_length == 0
    aia = issuing.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
    assert [item.access_location.value for item in aia] == [
        "http://pki.example.test/ca/root-ca.cer",
        "http://pki-backup.example.test/ca/root-ca.cer",
    ]
    points = issuing.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value
    assert [name.value for point in points for name in point.full_name] == [
        "http://pki.example.test/crl/root-ca.crl",
        "http://pki-backup.example.test/crl/root-ca.crl",
    ]

    assert service.settings.public_dir.joinpath("ca/root-ca.cer").is_file()
    assert service.settings.public_dir.joinpath("crl/document-signing-ca.crl").is_file()
    public_index = service.settings.public_dir.joinpath("index.html").read_text()
    assert (
        "Published identically at <code>pki.example.test</code> and "
        "<code>pki-backup.example.test</code>." in public_index
    )
    assert service.publication_status()["current"] is True
    assert (
        service.settings.state_dir.joinpath("openssl-export/serial").read_text().strip() == "2000"
    )


def test_offline_root_crl_refresh(initialized_service):
    service, setup_secrets = initialized_service
    result = service.refresh_root_crl(
        root_key_pem=bytearray(setup_secrets.private_keys["root-ca-private-key.pem"]),
        root_key_passphrase=bytearray(ROOT_PASSPHRASE.encode()),
    )
    assert result.crl_number == 0x1001
    crl = x509.load_der_x509_crl((service.settings.public_dir / "crl/root-ca.crl").read_bytes())
    assert crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 0x1001


def test_issue_restart_revoke_and_openssl_verify(initialized_service):
    service, setup_secrets = initialized_service
    issued = issue_secretary(service, setup_secrets)
    try:
        assert issued.certificate_serial == "2000"
        assert issued.pkcs12_bytes is not None
        pfx_key, pfx_certificate, pfx_chain = pkcs12.load_key_and_certificates(
            bytes(issued.pkcs12_bytes), b"PFX-Test-Passphrase-2026!"
        )
        assert pfx_key.key_size == 3072
        assert pfx_certificate.serial_number == 0x2000
        assert len(pfx_chain) == 2
        state = service.store.load()
        signer_record = next(c for c in state["certificates"] if c["role"] == "signer")
        signer = certificate_from_record(signer_record)
        basic = signer.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        usage = signer.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        assert basic.ca is False
        assert usage.digital_signature and usage.content_commitment
        assert not usage.key_cert_sign and not usage.crl_sign
        with pytest.raises(x509.ExtensionNotFound):
            signer.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
        aia = signer.extensions.get_extension_for_oid(
            ExtensionOID.AUTHORITY_INFORMATION_ACCESS
        ).value
        assert [item.access_location.value for item in aia] == [
            "http://pki.example.test/ca/document-signing-ca.cer",
            "http://pki-backup.example.test/ca/document-signing-ca.cer",
        ]

        public = service.settings.public_dir
        signer_path = public / f"certs/{signer_record['filename_stem']}.pem"
        verified = subprocess.run(
            [
                "openssl",
                "verify",
                "-CAfile",
                str(public / "ca/root-ca.pem"),
                "-untrusted",
                str(public / "ca/document-signing-ca.pem"),
                str(signer_path),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert verified.returncode == 0, verified.stderr
        assert "OK" in verified.stdout

        restarted = PKIService(service.settings)
        assert len(restarted.inventory()) == 3
        result = restarted.revoke_signers(
            [issued.certificate_id],
            "cessationOfOperation",
            issuing_key_pem=bytearray(setup_secrets.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(ISSUING_PASSPHRASE.encode()),
        )
        assert result.crl_number == 0x2001
        assert restarted.inventory(status="revoked")[0]["id"] == issued.certificate_id
        assert restarted.inspect_certificate(issued.certificate_id)["chain_valid"] is False
        detailed_audit = next(
            event
            for event in restarted.audit_events()
            if event["operation"] == "certificate_revoked"
        )
        assert detailed_audit["certificate_serial"] == "2000"
        assert detailed_audit["certificate_fingerprint"] == issued.certificate_fingerprint

        crl = x509.load_der_x509_crl((public / "crl/document-signing-ca.crl").read_bytes())
        assert crl.get_revoked_certificate_by_serial_number(0x2000) is not None
        crl_check = subprocess.run(
            [
                "openssl",
                "crl",
                "-inform",
                "DER",
                "-in",
                str(public / "crl/document-signing-ca.crl"),
                "-noout",
                "-verify",
                "-CAfile",
                str(public / "ca/document-signing-ca.pem"),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert crl_check.returncode == 0, crl_check.stderr
    finally:
        issued.wipe()


def test_wrong_ca_key_does_not_mutate_state(initialized_service):
    service, setup_secrets = initialized_service
    before = service.store.load()["revision"]
    request = IssueRequest(
        signer=SignerIdentity(
            common_name="Wrong Key Test",
            email="wrong@example.test",
            organizational_unit="Treasurer",
            signer_role="Treasurer",
        ),
        validity_days=30,
        issuing_key_pem=bytearray(setup_secrets.private_keys["root-ca-private-key.pem"]),
        issuing_key_passphrase=bytearray(ROOT_PASSPHRASE.encode()),
        output_key_passphrase=bytearray(b"Output-Test-Passphrase!"),
    )
    with pytest.raises(OperationError, match="does not match"):
        service.issue_signer(request)
    assert service.store.load()["revision"] == before


def test_no_private_material_persisted(initialized_service):
    service, setup_secrets = initialized_service
    issued = issue_secretary(service, setup_secrets)
    try:
        forbidden = [
            b"-----BEGIN PRIVATE KEY-----",
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
            ROOT_PASSPHRASE.encode(),
            ISSUING_PASSPHRASE.encode(),
            b"Signer-Test-Passphrase-2026!",
            b"PFX-Test-Passphrase-2026!",
        ]
        for root in (service.settings.state_dir, service.settings.public_dir):
            for path in root.rglob("*"):
                if not path.is_file():
                    continue
                content = path.read_bytes()
                assert not any(marker in content for marker in forbidden), str(path)
        assert not list(service.settings.state_dir.rglob("*.p12"))
        assert not list(service.settings.public_dir.rglob("*.p12"))
        assert not list(service.settings.state_dir.rglob("*.key"))
        state_text = service.settings.state_dir.joinpath("state.json").read_text()
        parsed = json.loads(state_text)
        assert parsed["checksum_sha256"]
        for cert in parsed["certificates"]:
            x509.load_der_x509_certificate(base64.b64decode(cert["certificate_der_b64"]))
    finally:
        issued.wipe()


def test_checksum_tampering_is_detected(initialized_service):
    service, _ = initialized_service
    path = service.settings.state_dir / "state.json"
    state = json.loads(path.read_text())
    state["store_config"]["organization"] = "Tampered"
    path.write_text(json.dumps(state), encoding="utf-8")
    with pytest.raises(StateError, match="checksum"):
        service.store.load()


def test_renewal_uses_new_key_and_does_not_revoke_old(initialized_service):
    service, setup_secrets = initialized_service
    original = issue_secretary(service, setup_secrets, pfx=False)
    replacement = service.issue_signer(
        IssueRequest(
            signer=SignerIdentity(
                common_name="Edward Example",
                email="secretary@example.test",
                organizational_unit="Corporate Secretary",
                signer_role="Secretary",
            ),
            validity_days=730,
            issuing_key_pem=bytearray(setup_secrets.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(ISSUING_PASSPHRASE.encode()),
            output_key_passphrase=bytearray(b"Replacement-Test-Passphrase!"),
            supersedes_id=original.certificate_id,
        )
    )
    try:
        state = service.store.load()
        new_record = next(
            item for item in state["certificates"] if item["id"] == replacement.certificate_id
        )
        assert replacement.certificate_serial == "2001"
        assert new_record["supersedes_id"] == original.certificate_id
        assert state["revocations"] == []
        assert bytes(replacement.private_keys["signer-private-key.pem"]) != bytes(
            original.private_keys["signer-private-key.pem"]
        )
    finally:
        original.wipe()
        replacement.wipe()


def test_malformed_stored_certificate_is_flagged(initialized_service):
    service, setup_secrets = initialized_service
    issued = issue_secretary(service, setup_secrets, pfx=False)
    try:
        with service.store.operation_lock():
            state = service.store.load()
            record = next(
                item for item in state["certificates"] if item["id"] == issued.certificate_id
            )
            record["certificate_der_b64"] = "bm90LWEtY2VydGlmaWNhdGU="
            state["revision"] += 1
            service.store.save(state)
        malformed = service.inventory(status="malformed/unknown")
        assert [item["id"] for item in malformed] == [issued.certificate_id]
        with pytest.raises(OperationError, match="malformed"):
            service.inspect_certificate(issued.certificate_id)
    finally:
        issued.wipe()


def test_test_mode_requires_separate_named_paths(tmp_path):
    with pytest.raises(ValueError, match="test-specific"):
        Settings(
            state_dir=tmp_path / "state",
            public_dir=tmp_path / "public",
            test_mode=True,
        ).validate()


def test_publication_refuses_preexisting_secret_file(initialized_service):
    service, _ = initialized_service
    forbidden = service.settings.public_dir / "accidental.key"
    forbidden.write_text("-----BEGIN PRIVATE KEY-----\ndummy\n-----END PRIVATE KEY-----\n")
    with pytest.raises(PublicationError, match="forbidden secret-file"):
        service.rebuild_publication()


def test_partial_authentication_configuration_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="configured together"):
        Settings(
            state_dir=tmp_path / "state",
            public_dir=tmp_path / "public",
            admin_username="incomplete",
        ).validate()
