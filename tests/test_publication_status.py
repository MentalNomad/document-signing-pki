from __future__ import annotations

import base64
import hashlib
import io
import sys

import pytest

from app import cli
from app.crypto import colon_hex
from app.main import create_app
from tests.conftest import ISSUING_PASSPHRASE, ROOT_PASSPHRASE
from tests.test_core import issue_secretary
from tests.test_web import _client, _csrf


@pytest.mark.parametrize("initialized_service", ["", "backup.example.test"], indirect=True)
def test_local_status_does_not_imply_remote_verification(initialized_service):
    service, _ = initialized_service
    hosts = service.store.load()["store_config"]
    expected = [
        {"host": host, "delivery": "unknown", "verification": "unverified"}
        for host in (hosts["primary_host"], hosts["backup_host"])
        if host
    ]
    status = service.publication_status()
    assert status["current"] is status["local_current"] is True
    assert status["remote_hosts"] == expected
    for crl in status["expected_crls"]:
        data = service.settings.public_dir.joinpath(crl["filename"]).read_bytes()
        assert crl["sha256"] == colon_hex(hashlib.sha256(data).digest())
    service.settings.public_dir.joinpath("index.html").write_bytes(b"incomplete")
    assert not service.publication_status()["local_current"]
    service.rebuild_publication()

    service.settings.public_dir.joinpath("crl/document-signing-ca.crl").unlink()
    status = service.publication_status()
    assert status["current"] is status["local_current"] is False
    assert status["remote_hosts"] == expected
    service.export_public_bundle()
    assert service.publication_status()["local_current"]
    assert service.publication_status()["remote_hosts"] == expected


@pytest.mark.anyio
async def test_local_revocation_with_failed_rebuild_then_refresh(initialized_service, monkeypatch):
    original, keys = initialized_service
    signer = issue_secretary(original, keys, pfx=False)
    signer.wipe()
    app = create_app(original.settings)
    service = app.state.service

    def fail_rebuild(_state):
        raise OSError("simulated local failure")

    async with _client(app) as client:
        auth = {
            "csrf_token": _csrf((await client.get("/revoke")).text),
            "issuing_key": bytes(keys.private_keys["issuing-ca-private-key.pem"]).decode(),
            "issuing_passphrase": ISSUING_PASSPHRASE,
        }
        with monkeypatch.context() as patch:
            patch.setattr(service.publisher, "rebuild", fail_rebuild)
            result = await client.post(
                "/revoke/execute",
                data={
                    **auth,
                    "confirmed": "yes",
                    "certificate_id": str(signer.certificate_id),
                    "reason": "cessationOfOperation",
                },
            )
        assert result.status_code == 200
        assert "Revocation recorded locally" in result.text
        assert "Remote publication is unverified" in result.text
        assert "Do not distribute" in result.text
        state = service.store.load()
        assert state["revocations"][0]["certificate_id"] == signer.certificate_id
        crl = base64.b64decode(state["crls"][-1]["crl_der_b64"], validate=True)
        assert colon_hex(hashlib.sha256(crl).digest()) in result.text
        assert "Rebuild required" in (await client.get("/publication")).text
        assert colon_hex(hashlib.sha256(crl).digest()) in (await client.get("/publication")).text
        assert "Remote publication is unverified" in (await client.get("/")).text

        rebuilt = await client.post("/publication/rebuild", data={"csrf_token": auth["csrf_token"]})
        assert "Local files current" in rebuilt.text
        assert "Published revision" not in rebuilt.text
        for host in ("pki.example.test", "pki-backup.example.test"):
            assert f"<code>{host}</code>" in rebuilt.text
        assert rebuilt.text.count("<td>Unverified</td>") == 2
        assert rebuilt.text.count("<td>Unknown</td>") == 2

        refresh = await client.post("/crls/refresh", data=auth)
        assert refresh.status_code == 200
        assert "Issuing CA CRL generated locally" in refresh.text
        assert "Remote publication is unverified" in refresh.text
        refreshed = service.settings.public_dir.joinpath("crl/document-signing-ca.crl").read_bytes()
        assert refreshed != crl
        assert colon_hex(hashlib.sha256(refreshed).digest()) in refresh.text


def test_offline_cli_reports_failed_local_build_without_claiming_delivery(
    initialized_service, monkeypatch, capsys
):
    service, keys = initialized_service
    monkeypatch.setattr(cli.Settings, "from_env", lambda: service.settings)
    monkeypatch.setattr(sys, "argv", ["document-signing-pki", "refresh-root-crl", "--offline"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: ROOT_PASSPHRASE)
    stdin = io.TextIOWrapper(io.BytesIO(keys.private_keys["root-ca-private-key.pem"]))
    monkeypatch.setattr(sys, "stdin", stdin)

    def fail_rebuild(self, state):
        raise OSError("simulated failure")

    with monkeypatch.context() as patch:
        patch.setattr(type(service.publisher), "rebuild", fail_rebuild)
        cli.main()
    result = capsys.readouterr()
    assert "Root CRL 1001 saved in local state" in result.out
    assert "Remote publication is unverified" in result.out
    assert "generated and published" not in result.out
    assert "Do not distribute" in result.err
    assert not service.publication_status()["current"]
    monkeypatch.setattr(sys, "argv", ["document-signing-pki", "rebuild-publication"])
    cli.main()
    assert "Remote publication is unverified" in capsys.readouterr().out
    crl = (service.settings.public_dir / "crl/root-ca.crl").read_bytes()
    assert colon_hex(hashlib.sha256(crl).digest()) in result.out
    assert service.publication_status()["current"]
