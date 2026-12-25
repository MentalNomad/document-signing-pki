from __future__ import annotations

import hashlib
import subprocess
import sys
from html.parser import HTMLParser

import httpx2
import pytest
from fastapi import HTTPException, Request

import app.main as main_module
from app.cli import create_demo
from app.config import Settings
from app.crypto import PKIIdentity
from app.main import create_app
from app.security import hash_admin_password
from app.service import SetupRequest
from tests.conftest import ISSUING_PASSPHRASE, MAINTENANCE_BUNDLE_SECRET, ROOT_PASSPHRASE


class _CSRFParser(HTMLParser):
    token: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "input" and self.token is None:
            attributes = dict(attrs)
            if attributes.get("name") == "csrf_token":
                self.token = attributes.get("value")


def _csrf(html: str) -> str:
    parser = _CSRFParser()
    parser.feed(html)
    parser.close()
    assert parser.token
    return parser.token


def _client(app, *, base_url: str = "http://testserver") -> httpx2.AsyncClient:
    return httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app, client=("testclient", 50000)),
        base_url=base_url,
        follow_redirects=True,
    )


def _initialized_app(tmp_path):
    settings = Settings(
        state_dir=tmp_path / "test-web-state",
        public_dir=tmp_path / "test-web-public",
        test_mode=True,
        maintenance_bundle_secret=MAINTENANCE_BUNDLE_SECRET,
    )
    app = create_app(settings)
    service = app.state.service
    setup = service.setup(
        SetupRequest(
            identity=PKIIdentity(
                country="US",
                state_or_province="Test State",
                locality="Test City",
                organization="Web Test Organization",
                root_common_name="Web Test Root CA",
                issuing_common_name="Web Test Document Signing CA",
                contact_email="pki@example.test",
                primary_host="pki.example.test",
                backup_host="backup.example.test",
            ),
            root_passphrase=bytearray(ROOT_PASSPHRASE.encode()),
            issuing_passphrase=bytearray(ISSUING_PASSPHRASE.encode()),
        ),
        root_key_size=2048,
        issuing_key_size=2048,
    )
    return app, service, setup


@pytest.mark.anyio
async def test_security_headers_csrf_and_one_time_secret(tmp_path):
    app, service, setup = _initialized_app(tmp_path)
    try:
        async with _client(app) as client:
            page = await client.get("/issue")
            assert page.status_code == 200
            assert 'value="Web Test Organization" readonly' in page.text
            assert page.headers["cache-control"].startswith("no-store")
            assert "default-src 'none'" in page.headers["content-security-policy"]
            assert page.headers["x-frame-options"] == "DENY"

            rejected = await client.post("/issue", data={})
            assert rejected.status_code == 403
            oversized = await client.post(
                "/issue",
                content=b"x" * 524289,
                headers={"content-type": "application/x-www-form-urlencoded"},
            )
            assert oversized.status_code == 413
            assert oversized.headers["cache-control"].startswith("no-store")

            token = _csrf(page.text)
            response = await client.post(
                "/issue",
                data={
                    "csrf_token": token,
                    "common_name": "Web Secretary",
                    "email": "secretary@example.test",
                    "organizational_unit": "Corporate Secretary",
                    "signer_role": "Secretary",
                    "validity_days": "730",
                    "issuing_key": bytes(setup.private_keys["issuing-ca-private-key.pem"]).decode(),
                    "issuing_passphrase": ISSUING_PASSPHRASE,
                    "output_passphrase": "Web-Signer-Passphrase-2026!",
                    "output_passphrase_confirm": "Web-Signer-Passphrase-2026!",
                },
            )
            assert response.status_code == 200
            assert response.text.count("-----BEGIN ENCRYPTED PRIVATE KEY-----") == 1
            assert "This is the only display" in response.text
            assert "-----BEGIN ENCRYPTED PRIVATE KEY-----" not in response.headers.get(
                "set-cookie", ""
            )
            next_page = await client.get("/certificates")
            assert "-----BEGIN ENCRYPTED PRIVATE KEY-----" not in next_page.text
            renew = await client.get("/renew")
            assert renew.status_code == 200
            assert "Web Secretary" in renew.text
            signer = next(item for item in service.inventory() if item["role"] == "signer")
            assert f'href="/certificates/{signer["id"]}/renew"' in renew.text

        for root in (service.settings.state_dir, service.settings.public_dir):
            for path in root.rglob("*"):
                if path.is_file():
                    assert b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in path.read_bytes()
    finally:
        setup.wipe()


@pytest.mark.anyio
async def test_non_loopback_authentication(tmp_path):
    password = "Administrator-Test-Passphrase-2026!"
    settings = Settings(
        state_dir=tmp_path / "auth-state",
        public_dir=tmp_path / "auth-public",
        bind_host="0.0.0.0",
        external_url="https://pki-admin.example.test",
        admin_username="pki-admin",
        admin_password_hash=hash_admin_password(password),
        session_secret="test-session-secret-value-that-is-long-enough",
        trusted_hosts=("pki-admin.example.test",),
    )
    app = create_app(settings)
    async with _client(app, base_url="https://pki-admin.example.test") as client:
        login = await client.get("/login")
        token = _csrf(login.text)
        wrong = await client.post(
            "/login",
            data={"csrf_token": token, "username": "pki-admin", "password": "wrong"},
        )
        assert wrong.status_code == 401
        token = _csrf(wrong.text)
        accepted = await client.post(
            "/login",
            data={"csrf_token": token, "username": "pki-admin", "password": password},
            follow_redirects=False,
        )
        assert accepted.status_code == 303
        cookie = accepted.headers["set-cookie"].lower()
        assert "httponly" in cookie
        assert "samesite=strict" in cookie
        assert "secure" in cookie


@pytest.mark.anyio
async def test_setup_page_allows_non_loopback_in_test_mode(tmp_path):
    password = "Administrator-Test-Passphrase-2026!"
    settings = Settings(
        state_dir=tmp_path / "test-auth-state",
        public_dir=tmp_path / "test-auth-public",
        bind_host="0.0.0.0",
        test_mode=True,
        external_url="https://pki-admin.example.test",
        admin_username="pki-admin",
        admin_password_hash=hash_admin_password(password),
        session_secret="test-session-secret-value-that-is-long-enough",
        trusted_hosts=("pki-admin.example.test",),
    )
    app = create_app(settings)
    async with _client(app, base_url="https://pki-admin.example.test") as client:
        login = await client.get("/login")
        token = _csrf(login.text)
        accepted = await client.post(
            "/login",
            data={"csrf_token": token, "username": "pki-admin", "password": password},
            follow_redirects=False,
        )
        assert accepted.status_code == 303
        setup_page = await client.get("/setup")
        assert setup_page.status_code == 200
        assert "Initial Setup" in setup_page.text
        assert 'name="country" value=' not in setup_page.text
        assert 'name="state_or_province" value=' not in setup_page.text
        assert 'name="primary_host" required placeholder="pki.example.org"' in setup_page.text
        assert 'name="backup_host" placeholder="backup-pki.example.org"' in setup_page.text
        assert 'name="primary_host" value=' not in setup_page.text
        assert 'name="backup_host" value=' not in setup_page.text


@pytest.mark.anyio
async def test_maintenance_import_uses_raw_zip_and_csrf_header(tmp_path):
    app, service, setup = _initialized_app(tmp_path)
    try:
        bundle = service.export_public_bundle()
        async with _client(app) as client:
            page = await client.get("/maintenance")
            token = _csrf(page.text)
            assert (await client.get("/maintenance/export/public")).status_code == 405
            assert (await client.post("/maintenance/export/public")).status_code == 403
            exported = await client.post("/maintenance/export/public", data={"csrf_token": token})
            assert exported.status_code == 200
            assert exported.headers["content-type"] == "application/zip"
            rejected = await client.post("/maintenance/import/public", content=bundle)
            assert rejected.status_code == 403
            accepted = await client.post(
                "/maintenance/import/public",
                content=bundle,
                headers={
                    "content-type": "application/zip",
                    "x-csrf-token": token,
                    "x-corpsec-replace": "yes",
                },
            )
            assert accepted.status_code == 200
            assert "Publication bundle imported" in accepted.text
            full_bundle = service.export_maintenance_bundle()
            preview = await client.post(
                "/maintenance/preview/full",
                content=full_bundle,
                headers={
                    "content-type": "application/zip",
                    "x-csrf-token": token,
                    "x-corpsec-replace": "yes",
                },
            )
            assert preview.status_code == 200
            assert preview.json()["allowed"] is True
            restored = await client.post(
                "/maintenance/import/full",
                content=full_bundle,
                headers={
                    "content-type": "application/zip",
                    "x-csrf-token": token,
                    "x-corpsec-replace": "yes",
                    "x-corpsec-preview-sha256": hashlib.sha256(full_bundle).hexdigest(),
                },
            )
            assert restored.status_code == 200
            assert "Maintenance status imported" in restored.text
    finally:
        setup.wipe()


@pytest.mark.anyio
async def test_maintenance_import_rejects_streamed_oversized_body(monkeypatch):
    monkeypatch.setattr(main_module, "MAX_BUNDLE_BYTES", 8)
    chunks = [b"12345", b"67890"]

    async def receive():
        body = chunks.pop(0)
        return {"type": "http.request", "body": body, "more_body": bool(chunks)}

    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/maintenance/import/public",
            "headers": [(b"content-type", b"application/zip")],
        },
        receive,
    )
    with pytest.raises(HTTPException) as exc_info:
        await main_module._raw_zip_bundle(request)
    assert exc_info.value.status_code == 413


@pytest.mark.anyio
async def test_request_body_limit_rejects_chunked_form_without_content_length(tmp_path):
    settings = Settings(
        state_dir=tmp_path / "test-state",
        public_dir=tmp_path / "test-public",
        test_mode=True,
    )
    app = create_app(settings)
    chunks = [b"x" * main_module.DEFAULT_REQUEST_BODY_BYTES, b"y"]
    messages = []

    async def receive():
        body = chunks.pop(0)
        return {"type": "http.request", "body": body, "more_body": bool(chunks)}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "path": "/login",
        "raw_path": b"/login",
        "query_string": b"",
        "headers": [(b"content-type", b"application/x-www-form-urlencoded")],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
        "scheme": "http",
        "root_path": "",
    }
    await app(scope, receive, send)
    assert messages[0]["type"] == "http.response.start"
    assert messages[0]["status"] == 413


@pytest.mark.anyio
async def test_demo_has_all_required_states_and_no_keys(tmp_path):
    output = tmp_path / "test-demo"
    create_demo(output, fast=True)
    settings = Settings(
        state_dir=output / "test-state",
        public_dir=output / "test-public",
        test_mode=True,
    )
    app = create_app(settings)
    inventory = app.state.service.inventory()
    statuses = {item["status"] for item in inventory if item["role"] == "signer"}
    assert {"valid", "expiring soon", "expired", "revoked"} <= statuses
    # The demo is the input to the README's offline publication check.
    checked = subprocess.run(
        [sys.executable, "scripts/check_publication.py", "--location", str(settings.public_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert checked.returncode == 0, checked.stderr
    signer_id = next(item["id"] for item in inventory if item["role"] == "signer")
    async with _client(app) as client:
        for path in (
            "/",
            "/certificates",
            "/renew",
            f"/certificates/{signer_id}",
            f"/certificates/{signer_id}/renew",
            "/revoke",
            "/crls",
            "/publication",
            "/test-pki",
            "/documentation",
        ):
            response = await client.get(path)
            assert response.status_code == 200, path
    for path in output.rglob("*"):
        if path.is_file():
            assert b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in path.read_bytes()
