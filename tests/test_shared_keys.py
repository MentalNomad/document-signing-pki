from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace

import pytest
from cryptography import x509

import app.crypto as crypto_module
import app.service as service_module
from app.crypto import SignerIdentity
from app.main import create_app
from app.service import IssueRequest, OperationError
from tests.conftest import ISSUING_PASSPHRASE
from tests.test_core import issue_secretary
from tests.test_rollback import _contents
from tests.test_web import _client, _csrf


def _issuer(keys):
    return {
        "issuing_key_pem": bytearray(keys.private_keys["issuing-ca-private-key.pem"]),
        "issuing_key_passphrase": bytearray(ISSUING_PASSPHRASE.encode()),
    }


def _renew(service, keys, source, *, reuse=True):
    password = b"Signer-Test-Passphrase-2026!"
    result = service.issue_signer(
        IssueRequest(
            signer=SignerIdentity(
                common_name="Renamed Officer",
                email="officer@example.test",
                organizational_unit="Administration",
                signer_role="Officer",
            ),
            validity_days=90,
            output_key_passphrase=bytearray(password),
            supersedes_id=source.certificate_id,
            existing_signer_key_pem=(
                bytearray(source.private_keys["signer-private-key.pem"]) if reuse else None
            ),
            existing_signer_key_passphrase=bytearray(password) if reuse else None,
            signer_key_size=2048,
            **_issuer(keys),
        )
    )
    result.wipe()
    return result


def test_compromise_group_preserves_prior_revocation_and_audits_all(initialized_service):
    service, keys = initialized_service
    original = issue_secretary(service, keys, pfx=False)
    try:
        sibling = _renew(service, keys, original)
        other = _renew(service, keys, original)
        independent = _renew(service, keys, original, reuse=False)
        prior = service.revoke_signers([other.certificate_id], "superseded", **_issuer(keys))
        assert prior.certificate_ids == (other.certificate_id,)
        before = service.store.load()
        result = service.revoke_signers(
            [sibling.certificate_id, sibling.certificate_id], "keyCompromise", **_issuer(keys)
        )
        assert result.certificate_ids == (sibling.certificate_id, original.certificate_id)
        after = service.store.load()
        assert after["revision"] == before["revision"] + 1
        assert after["crls"][:-1] == before["crls"]
        assert after["revocations"][:1] == before["revocations"]
        new = after["revocations"][1:]
        assert len(new) == 2
        assert {row["reason"] for row in new} == {"keyCompromise"}
        assert {row["first_crl_number"] for row in new} == {result.crl_number}
        assert len({row["revoked_at"] for row in new}) == 1
        events = [e for e in service.audit_events() if e["revision"] == after["revision"]]
        assert {
            e["certificate_serial"] for e in events if e["operation"] == "certificate_revoked"
        } == {original.certificate_serial, sibling.certificate_serial}
        assert events[-1]["details"]["count"] == 2
        assert service.inspect_certificate(independent.certificate_id)["chain_valid"]
        with pytest.raises(OperationError, match="compromised"):
            _renew(service, keys, original)
        assert service.store.load() == after
        _renew(service, keys, original, reuse=False)
    finally:
        original.wipe()


@pytest.mark.anyio
async def test_review_expands_shared_keys_and_rechecks_confirmation(initialized_service):
    service, keys = initialized_service
    original = issue_secretary(service, keys, pfx=False)
    try:
        unrelated = issue_secretary(service, keys, pfx=False)
        unrelated.wipe()
        sibling = _renew(service, keys, original)
        async with _client(create_app(service.settings)) as client:
            form = {
                "csrf_token": _csrf((await client.get("/revoke")).text),
                "certificate_id": str(original.certificate_id),
                "reason": "keyCompromise",
            }

            async def review():
                page = await client.post("/revoke/review", data=form)
                assert page.status_code == 200
                assert "Revoke and generate local CRL" in page.text
                assert f"<code>{unrelated.certificate_serial}</code>" not in page.text
                return re.findall(r'name="certificate_id" value="(\d+)"', page.text)

            async def execute(ids):
                return await client.post(
                    "/revoke/execute",
                    data={
                        **form,
                        "certificate_id": ids,
                        "confirmed": "yes",
                        "issuing_key": keys.private_keys["issuing-ca-private-key.pem"].decode(),
                        "issuing_passphrase": ISSUING_PASSPHRASE,
                    },
                )

            first = await review()
            assert first == [str(original.certificate_id), str(sibling.certificate_id)]
            late = _renew(service, keys, original)
            before = service.store.load()
            stale = await execute(first)
            assert stale.status_code == 400
            assert "review revocation again" in stale.text
            assert service.store.load() == before
            current = await review()
            assert current == [*first, str(late.certificate_id)]
            result = await execute(current)
            assert result.status_code == 200
            assert "Remote publication is unverified" in result.text
            crl = x509.load_der_x509_crl(
                (service.settings.public_dir / "crl/document-signing-ca.crl").read_bytes()
            )
            assert {f"{entry.serial_number:X}" for entry in crl} == {
                original.certificate_serial,
                sibling.certificate_serial,
                late.certificate_serial,
            }
            assert all(
                entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
                == x509.ReasonFlags.key_compromise
                for entry in crl
            )
            assert service.inspect_certificate(unrelated.certificate_id)["chain_valid"]
            assert (await execute(current)).status_code == 400
    finally:
        original.wipe()


@pytest.mark.anyio
async def test_legacy_single_revocation_survives_upgrade_and_recovery(
    initialized_service, tmp_path, monkeypatch
):
    old, keys = initialized_service
    original = issue_secretary(old, keys, pfx=False)
    try:
        sibling = _renew(old, keys, original)
        # Reproduce the former single-serial behavior only while making this fixture.
        with monkeypatch.context() as prior:
            for module in (crypto_module, service_module):
                prior.setattr(module, "sharing_signer_keys", lambda state, ids: ids)
            old.revoke_signers([original.certificate_id], "keyCompromise", **_issuer(keys))
        bundle = old.export_maintenance_bundle()
        previous = old.store.load()
        state_bytes = _contents(old.settings.state_dir)
        public_bytes = _contents(old.settings.public_dir)
        app = create_app(old.settings)
        upgraded = app.state.service
        async with _client(app) as client:
            assert "unrevoked credential" in (await client.get("/")).text
            assert "Shares a compromised key" in (await client.get("/certificates")).text
            path = f"/certificates/{sibling.certificate_id}/renew"
            assert "reuse_existing_key" not in (await client.get(path)).text
        assert upgraded.inventory(status="compromised key")[0]["id"] == sibling.certificate_id
        details = upgraded.inspect_certificate(sibling.certificate_id)
        assert not details["revoked"] and not details["chain_valid"]
        assert not upgraded.publication_status()["local_current"]
        source = replace(original, certificate_id=sibling.certificate_id)
        with pytest.raises(OperationError, match="compromised"):
            _renew(upgraded, keys, source)
        assert _contents(old.settings.state_dir) == state_bytes
        assert _contents(old.settings.public_dir) == public_bytes

        recovered = create_app(
            replace(
                old.settings,
                state_dir=tmp_path / "test-recovery-state",
                public_dir=tmp_path / "test-recovery-public",
            )
        )
        async with _client(recovered) as client:
            headers = {
                "content-type": "application/zip",
                "x-csrf-token": _csrf((await client.get("/maintenance")).text),
            }
            preview = await client.post(
                "/maintenance/preview/full", headers=headers, content=bundle
            )
            assert preview.json()["allowed"]
            headers["x-corpsec-preview-sha256"] = hashlib.sha256(bundle).hexdigest()
            restored = await client.post(
                "/maintenance/import/full", headers=headers, content=bundle
            )
            assert restored.status_code == 200
        service = recovered.state.service
        assert service.store.load() == previous
        assert service.store.audit_path.read_bytes().startswith(old.store.audit_path.read_bytes())
        assert service.publication_status()["local_current"]
        public = service.settings.public_dir
        rows = json.loads((public / "status/certificates.json").read_bytes())["certificates"]
        risk = next(row for row in rows if row["serial"] == sibling.certificate_serial)
        assert risk["status"] == "compromised key" and risk["revoked_at"] is None
        assert "compromised key" in (public / "index.html").read_text()
        with pytest.raises(OperationError, match="compromised"):
            _renew(service, keys, source)
        service.revoke_signers([sibling.certificate_id], "keyCompromise", **_issuer(keys))
        assert service.store.load()["revocations"][:1] == previous["revocations"]
        assert not service.inventory(status="compromised key")
        _renew(service, keys, sibling, reuse=False)
    finally:
        original.wipe()
