from __future__ import annotations

import json
import zipfile
from io import BytesIO

import pytest

from app.config import Settings
from app.service import OperationError, PKIService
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
    with pytest.raises(RuntimeError, match="simulated publication failure"):
        target.import_maintenance_bundle(bundle, replace_existing=True)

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
    with pytest.raises(OperationError, match="private-key material"):
        service.import_maintenance_bundle(output.getvalue(), replace_existing=True)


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
    with pytest.raises(OperationError, match="integrity verification failed"):
        service.import_maintenance_bundle(output.getvalue(), replace_existing=True)


def test_public_bundle_rejects_duplicate_or_unchecked_files(initialized_service):
    service, _ = initialized_service
    bundle = service.export_public_bundle()
    with zipfile.ZipFile(BytesIO(bundle)) as source:
        files = {name: source.read(name) for name in source.namelist()}
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        with pytest.warns(UserWarning, match="Duplicate name"):
            archive.writestr("index.html", b"duplicate")
    with pytest.raises(OperationError, match="duplicate file"):
        service.import_public_bundle(output.getvalue(), replace_existing=True)

    files["unexpected.html"] = b"unchecked"
    files = {
        **files,
    }
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    with pytest.raises(OperationError, match="unsupported file"):
        service.import_public_bundle(output.getvalue(), replace_existing=True)

    files.pop("unexpected.html")
    files["SHA256SUMS"] = b"\xff"
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    with pytest.raises(OperationError, match="ASCII text"):
        service.import_public_bundle(output.getvalue(), replace_existing=True)
