from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

import app.service as service_module
from app.main import create_app
from app.service import TRANSACTION_BACKUP_PREFIX, OperationError, PKIService
from tests.test_web import _client, _csrf


def _contents(root):
    return {
        path.relative_to(root): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file() and path.name != ".operation.lock"
    }


def _backup(root):
    (backup,) = root.glob(f"{TRANSACTION_BACKUP_PREFIX}*")
    return backup


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("kind", "failed_file"),
    [("public", "index.html"), ("full", "index.html"), ("full", "state.json")],
)
async def test_failed_restore_keeps_originals_and_blocks_retry(
    initialized_service, monkeypatch, kind, failed_file
):
    source, _ = initialized_service
    settings = replace(source.settings, enable_reset=True)
    public = source.export_public_bundle()
    full = source.export_maintenance_bundle()
    app = create_app(settings)
    original_state = _contents(settings.state_dir)
    original_public = _contents(settings.public_dir)

    def fail_import(*args, **kwargs):
        raise OSError("synthetic import error")

    copy = service_module.shutil.copy2

    def fail_restore(src, dst, **kwargs):
        if src.name == failed_file:
            raise OSError("synthetic restore error")
        return copy(src, dst, **kwargs)

    with monkeypatch.context() as errors:
        errors.setattr(service_module, "_replace_directory", fail_import)
        errors.setattr(app.state.service.publisher, "rebuild", fail_import)
        errors.setattr(service_module.shutil, "copy2", fail_restore)
        async with _client(app) as client:
            page = await client.get("/maintenance")
            response = await client.post(
                f"/maintenance/import/{kind}",
                content=public if kind == "public" else full,
                headers={
                    "content-type": "application/zip",
                    "x-csrf-token": _csrf(page.text),
                    "x-corpsec-replace": "yes",
                    "x-corpsec-preview-sha256": hashlib.sha256(full).hexdigest(),
                },
            )
            assert response.status_code == 400
            assert "Import recovery required" in response.text
            assert "synthetic restore error" not in response.text

    assert _contents(_backup(settings.public_dir)) == original_public
    if kind == "full":
        assert _contents(_backup(settings.state_dir)) == original_state
        if failed_file == "index.html":
            # Public rollback failure did not prevent restoration of private state.
            for name, data in original_state.items():
                assert (settings.state_dir / name).read_bytes() == data
    else:
        assert _contents(settings.state_dir) == original_state
    before = _contents(settings.state_dir), _contents(settings.public_dir)
    restarted_app = create_app(settings)
    restarted = restarted_app.state.service
    async with _client(restarted_app) as client:
        for url in (
            "/",
            "/setup",
            "/maintenance",
            "/publication",
            "/crls",
            "/revoke",
            "/certificates",
        ):
            page = await client.get(url)
            assert page.status_code == 400
            assert "Import recovery required" in page.text
            assert "Initial offline PKI setup" not in page.text
    assert not restarted.preview_maintenance_bundle(full, replace_existing=True)["allowed"]
    for action in (
        lambda: restarted.import_public_bundle(public, replace_existing=True),
        lambda: restarted.import_maintenance_bundle(full, replace_existing=True),
        lambda: restarted.reset_local_store(confirmation="DELETE LOCAL PKI STATE"),
        restarted.rebuild_publication,
        restarted.export_maintenance_bundle,
        restarted.export_state_checkpoint,
        restarted.export_public_bundle,
    ):
        with pytest.raises(OperationError, match="Import recovery required"):
            action()
    assert (_contents(settings.state_dir), _contents(settings.public_dir)) == before


@pytest.mark.parametrize("private", [False, True])
def test_interrupted_backup_creation_preserves_unmoved_files(
    initialized_service, monkeypatch, private
):
    service, _ = initialized_service
    bundle = service.export_maintenance_bundle()
    root, other = service.settings.public_dir, service.settings.state_dir
    if private:
        root, other = other, root
    before = _contents(root)
    other_before = _contents(other)
    rename = Path.replace
    moved = []

    def interrupt(path, target):
        if path.parent == root:
            if moved:
                raise OSError("synthetic backup error")
            moved.append(path.name)
        elif path.parent.name.startswith(TRANSACTION_BACKUP_PREFIX):
            raise OSError("synthetic restore error")
        return rename(path, target)

    with monkeypatch.context() as errors:
        errors.setattr(Path, "replace", interrupt)
        with pytest.raises(OperationError, match="Import recovery required"):
            service.import_maintenance_bundle(bundle, replace_existing=True)
    backup = _backup(root)
    assert (backup / moved[0]).exists()
    for name, data in before.items():
        location = backup if name.parts[0] in moved else root
        assert (location / name).read_bytes() == data
    assert _contents(other) == other_before
    with pytest.raises(OperationError, match="Import recovery required"):
        PKIService(service.settings).import_maintenance_bundle(bundle, replace_existing=True)


def test_successful_public_rollback_restores_originals(initialized_service, monkeypatch):
    service, _ = initialized_service
    bundle = service.export_public_bundle()
    root = service.settings.public_dir
    before = _contents(root)

    def fail_import(*args, **kwargs):
        (root / "index.html").write_bytes(b"partial replacement")
        raise OSError("synthetic import error")

    monkeypatch.setattr(service_module, "_replace_directory", fail_import)
    with pytest.raises(OSError, match="synthetic import error"):
        service.import_public_bundle(bundle, replace_existing=True)
    assert _contents(root) == before
    assert not list(root.glob(f"{TRANSACTION_BACKUP_PREFIX}*"))
