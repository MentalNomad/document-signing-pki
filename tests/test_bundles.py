from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import zipfile
from io import BytesIO

import pytest

from app.config import Settings
from app.crypto import PKIIdentity, SignerIdentity
from app.service import IssueRequest, OperationError, PKIService, SetupRequest
from tests.conftest import MAINTENANCE_BUNDLE_SECRET


def _zip_names(bundle: bytes) -> set[str]:
    with zipfile.ZipFile(BytesIO(bundle)) as archive:
        return set(archive.namelist())


def test_public_publication_bundle_round_trips(initialized_service, tmp_path):
    service, _ = initialized_service
    bundle = service.export_public_bundle()
    names = _zip_names(bundle)
    assert "manifest.json" in names
    assert "SHA256SUMS" in names
    assert "ca/root-ca.cer" in names
    assert "crl/document-signing-ca.crl" in names
    assert b"PRIVATE KEY" not in bundle
    with zipfile.ZipFile(BytesIO(bundle)) as archive:
        manifest = json.loads(archive.read("manifest.json"))
    assert "public_dir" not in manifest

    target = PKIService(
        Settings(
            state_dir=tmp_path / "test-import-state",
            public_dir=tmp_path / "test-import-public",
            test_mode=True,
            maintenance_bundle_secret=MAINTENANCE_BUNDLE_SECRET,
        )
    )
    result = target.import_public_bundle(bundle, replace_existing=True)
    assert result.heading == "Publication bundle imported"
    assert target.settings.public_dir.joinpath("SHA256SUMS").is_file()
    assert target.settings.public_dir.joinpath("ca/root-ca.cer").is_file()


def test_maintenance_bundle_restores_state_and_rebuilds_publication(initialized_service, tmp_path):
    service, _ = initialized_service
    bundle = service.export_maintenance_bundle()
    names = _zip_names(bundle)
    assert {"manifest.json", "state.json"} <= names
    assert b"PRIVATE KEY" not in bundle

    target = PKIService(
        Settings(
            state_dir=tmp_path / "test-restored-state",
            public_dir=tmp_path / "test-restored-public",
            test_mode=True,
            maintenance_bundle_secret=MAINTENANCE_BUNDLE_SECRET,
        )
    )
    result = target.import_maintenance_bundle(bundle, replace_existing=True)
    assert result.heading == "Maintenance status imported"
    assert target.store.load()["revision"] == service.store.load()["revision"]
    assert target.settings.public_dir.joinpath("status/certificates.json").is_file()


def test_maintenance_import_works_with_read_only_mount_parent(initialized_service, tmp_path):
    service, _ = initialized_service
    bundle = service.export_maintenance_bundle()
    mount_parent = tmp_path / "test-read-only-parent"
    state_dir = mount_parent / "test-state"
    public_dir = mount_parent / "test-public"
    state_dir.mkdir(parents=True)
    public_dir.mkdir()
    public_dir.joinpath("stale-publication.txt").write_text("stale", encoding="utf-8")
    target = PKIService(
        Settings(
            state_dir=state_dir,
            public_dir=public_dir,
            test_mode=True,
            maintenance_bundle_secret=MAINTENANCE_BUNDLE_SECRET,
        )
    )

    mount_parent.chmod(0o555)
    try:
        target.import_maintenance_bundle(bundle, replace_existing=True)
    finally:
        mount_parent.chmod(0o755)

    assert target.store.load()["revision"] == service.store.load()["revision"]
    assert not public_dir.joinpath("stale-publication.txt").exists()
    assert not any(path.name.startswith(".maintenance-backup-") for path in state_dir.iterdir())
    assert not any(path.name.startswith(".maintenance-backup-") for path in public_dir.iterdir())


def test_maintenance_import_rolls_back_after_publication_failure(
    initialized_service, tmp_path, monkeypatch
):
    service, _ = initialized_service
    bundle = service.export_maintenance_bundle()
    target = PKIService(
        Settings(
            state_dir=tmp_path / "test-rollback-state",
            public_dir=tmp_path / "test-rollback-public",
            test_mode=True,
            maintenance_bundle_secret=MAINTENANCE_BUNDLE_SECRET,
        )
    )
    target.import_maintenance_bundle(bundle, replace_existing=True)
    target.settings.public_dir.joinpath("operator-note.txt").write_text(
        "preserve on rollback", encoding="utf-8"
    )
    original_state = {
        path.relative_to(target.settings.state_dir): path.read_bytes()
        for path in target.settings.state_dir.rglob("*")
        if path.is_file() and path.name != target.store.lock_path.name
    }
    original_public = {
        path.relative_to(target.settings.public_dir): path.read_bytes()
        for path in target.settings.public_dir.rglob("*")
        if path.is_file()
    }

    def fail_rebuild(_state):
        raise RuntimeError("simulated publication failure")

    monkeypatch.setattr(target.publisher, "rebuild", fail_rebuild)
    with pytest.raises(RuntimeError) as error:
        target.import_maintenance_bundle(bundle, replace_existing=True)
    assert "simulated publication failure" in str(error.value)

    restored_state = {
        path.relative_to(target.settings.state_dir): path.read_bytes()
        for path in target.settings.state_dir.rglob("*")
        if path.is_file() and path.name != target.store.lock_path.name
    }
    restored_public = {
        path.relative_to(target.settings.public_dir): path.read_bytes()
        for path in target.settings.public_dir.rglob("*")
        if path.is_file()
    }
    assert restored_state == original_state
    assert restored_public == original_public


def test_maintenance_import_rejects_private_material(initialized_service):
    service, _ = initialized_service
    bundle = service.export_maintenance_bundle()
    with zipfile.ZipFile(BytesIO(bundle)) as source:
        files = {name: source.read(name) for name in source.namelist()}
    files["state.json"] = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    files["manifest.json"] = json.dumps(
        {"bundle_type": "corpsec-pki-full-maintenance-status"}
    ).encode()
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    with pytest.raises(OperationError) as error:
        service.import_maintenance_bundle(output.getvalue(), replace_existing=True)
    assert "private-key material" in str(error.value)


def test_maintenance_import_rejects_tampered_bundle(initialized_service):
    service, _ = initialized_service
    bundle = service.export_maintenance_bundle()
    with zipfile.ZipFile(BytesIO(bundle)) as source:
        files = {name: source.read(name) for name in source.namelist()}
    files["audit.jsonl"] = b'{"tampered":true}\n'
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    with pytest.raises(OperationError) as error:
        service.import_maintenance_bundle(output.getvalue(), replace_existing=True)
    assert "integrity verification failed" in str(error.value)


def test_maintenance_import_rejects_stale_state(initialized_service):
    service, setup = initialized_service
    stale_bundle = service.export_maintenance_bundle()
    issued = service.issue_signer(
        IssueRequest(
            signer=SignerIdentity(
                common_name="Stale Test Signer",
                email="stale@example.test",
                organizational_unit="Secretary",
                signer_role="Secretary",
            ),
            validity_days=30,
            issuing_key_pem=bytearray(setup.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(b"Issuing-Test-Passphrase-2026!"),
            output_key_passphrase=bytearray(b"Stale-Test-Passphrase-2026!"),
        )
    )
    issued.wipe()
    with pytest.raises(OperationError) as error:
        service.import_maintenance_bundle(stale_bundle, replace_existing=True)
    assert "stale" in str(error.value)


def test_maintenance_import_rejects_a_higher_revision_fork(initialized_service, tmp_path):
    service, setup = initialized_service
    base_bundle = service.export_maintenance_bundle()
    issued = service.issue_signer(
        IssueRequest(
            signer=SignerIdentity(
                common_name="Fork Source",
                email="fork@example.test",
                organizational_unit="Secretary",
                signer_role="Secretary",
            ),
            validity_days=30,
            issuing_key_pem=bytearray(setup.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(b"Issuing-Test-Passphrase-2026!"),
            output_key_passphrase=bytearray(b"Fork-Source-Passphrase-2026!"),
        )
    )
    try:
        service.revoke_signers(
            [issued.certificate_id],
            "cessationOfOperation",
            issuing_key_pem=bytearray(setup.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(b"Issuing-Test-Passphrase-2026!"),
        )
    finally:
        issued.wipe()

    fork = PKIService(
        Settings(
            state_dir=tmp_path / "test-fork-state",
            public_dir=tmp_path / "test-fork-public",
            test_mode=True,
            maintenance_bundle_secret=MAINTENANCE_BUNDLE_SECRET,
        )
    )
    fork.import_maintenance_bundle(base_bundle, replace_existing=True)
    for _ in range(3):
        fork.refresh_issuing_crl(
            issuing_key_pem=bytearray(setup.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(b"Issuing-Test-Passphrase-2026!"),
        )
    fork_bundle = fork.export_maintenance_bundle()
    with pytest.raises(OperationError) as error:
        service.import_maintenance_bundle(fork_bundle, replace_existing=True)
    assert "divergent fork" in str(error.value)


def test_old_public_bundle_cannot_replace_a_newer_revocation(initialized_service):
    service, setup = initialized_service
    old_bundle = service.export_public_bundle()
    issued = service.issue_signer(
        IssueRequest(
            signer=SignerIdentity(
                common_name="Revocation Source",
                email="revocation@example.test",
                organizational_unit="Secretary",
                signer_role="Secretary",
            ),
            validity_days=30,
            issuing_key_pem=bytearray(setup.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(b"Issuing-Test-Passphrase-2026!"),
            output_key_passphrase=bytearray(b"Revocation-Source-Passphrase-2026!"),
        )
    )
    try:
        service.revoke_signers(
            [issued.certificate_id],
            "cessationOfOperation",
            issuing_key_pem=bytearray(setup.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(b"Issuing-Test-Passphrase-2026!"),
        )
    finally:
        issued.wipe()
    with pytest.raises(OperationError) as error:
        service.import_public_bundle(old_bundle, replace_existing=True)
    assert "revision" in str(error.value)


def test_state_checkpoint_is_independent_of_maintenance_bundle(initialized_service):
    service, _ = initialized_service
    checkpoint = json.loads(service.export_state_checkpoint())
    state = service.store.load()
    assert checkpoint["pki_id"] == state["continuity"]["pki_id"]
    assert checkpoint["revision"] == state["revision"]
    assert (
        checkpoint["semantic_sha256"] == state["continuity"]["checkpoints"][-1]["semantic_sha256"]
    )


def test_maintenance_preview_reports_diff_and_binds_import_to_file(initialized_service):
    service, _ = initialized_service
    bundle = service.export_maintenance_bundle()
    preview = service.preview_maintenance_bundle(bundle, replace_existing=True)
    assert preview["allowed"] is True
    assert preview["current_revision"] == preview["revision"]
    assert preview["bundle_sha256"] == hashlib.sha256(bundle).hexdigest()
    with pytest.raises(OperationError) as error:
        service.import_maintenance_bundle(
            bundle + b"changed",
            replace_existing=True,
            expected_bundle_sha256=preview["bundle_sha256"],
        )
    assert "changed after its preview" in str(error.value)


def test_empty_production_recovery_requires_independent_checkpoint(tmp_path):
    source = PKIService(
        Settings(
            state_dir=tmp_path / "production-source-state",
            public_dir=tmp_path / "production-source-public",
            environment="production",
            admin_username="admin",
            admin_password_hash="configured-hash",
            session_secret="configured-session-secret",
            maintenance_bundle_secret=MAINTENANCE_BUNDLE_SECRET,
            enable_initial_setup=True,
        )
    )
    source.setup(
        SetupRequest(
            identity=PKIIdentity(
                country="US",
                state_or_province="Test State",
                locality="Recovery Test City",
                organization="Recovery Test Organization",
                root_common_name="Recovery Test Root CA",
                issuing_common_name="Recovery Test Issuing CA",
                contact_email="recovery@example.test",
                primary_host="recovery.example.test",
                backup_host="recovery-backup.example.test",
            ),
            root_passphrase=bytearray(b"Root-Recovery-Passphrase-2026!"),
            issuing_passphrase=bytearray(b"Issuing-Recovery-Passphrase-2026!"),
        ),
        root_key_size=2048,
        issuing_key_size=2048,
    ).wipe()
    bundle = source.export_maintenance_bundle()
    checkpoint = json.loads(source.export_state_checkpoint())
    target_settings = dict(
        state_dir=tmp_path / "production-recovery-state",
        public_dir=tmp_path / "production-recovery-public",
        environment="production",
        admin_username="admin",
        admin_password_hash="configured-hash",
        session_secret="configured-session-secret",
        maintenance_bundle_secret=MAINTENANCE_BUNDLE_SECRET,
    )
    target = PKIService(Settings(**target_settings))
    with pytest.raises(OperationError) as error:
        target.import_maintenance_bundle(bundle, replace_existing=True)
    assert "empty production recovery" in str(error.value)
    target_settings["recovery_pki_id"] = checkpoint["pki_id"]
    target_settings["recovery_checkpoint"] = (
        f"{checkpoint['revision']}:{checkpoint['semantic_sha256']}"
    )
    target = PKIService(Settings(**target_settings))
    result = target.import_maintenance_bundle(bundle, replace_existing=True)
    assert result.heading == "Maintenance status imported"


def test_independent_publication_monitor_validates_local_release(initialized_service):
    service, _ = initialized_service
    root = next(row for row in service.store.load()["certificates"] if row["role"] == "root_ca")
    result = subprocess.run(
        [
            sys.executable,
            "scripts/check_publication.py",
            "--location",
            str(service.settings.public_dir),
            "--location",
            str(service.settings.public_dir),
            "--expected-root-fingerprint",
            root["fingerprint_sha256"],
            "--warn-days",
            "0",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "revision=1" in result.stdout


def test_public_bundle_rejects_duplicate_or_unchecked_files(initialized_service):
    service, _ = initialized_service
    bundle = service.export_public_bundle()
    with zipfile.ZipFile(BytesIO(bundle)) as source:
        files = {name: source.read(name) for name in source.namelist()}
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        with pytest.warns(UserWarning) as warnings:
            archive.writestr("index.html", b"duplicate")
        assert any("Duplicate name" in str(warning.message) for warning in warnings)
    with pytest.raises(OperationError) as error:
        service.import_public_bundle(output.getvalue(), replace_existing=True)
    assert "duplicate file" in str(error.value)

    files["unexpected.html"] = b"unchecked"
    files = {
        **files,
    }
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    with pytest.raises(OperationError) as error:
        service.import_public_bundle(output.getvalue(), replace_existing=True)
    assert "unsupported file" in str(error.value)

    files.pop("unexpected.html")
    files["SHA256SUMS"] = b"\xff"
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    with pytest.raises(OperationError) as error:
        service.import_public_bundle(output.getvalue(), replace_existing=True)
    assert "ASCII text" in str(error.value)
