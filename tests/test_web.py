from __future__ import annotations

import re

from starlette.testclient import TestClient

from app.cli import create_demo
from app.config import Settings
from app.crypto import PKIIdentity
from app.main import create_app
from app.security import hash_admin_password
from app.service import SetupRequest
from tests.conftest import ISSUING_PASSPHRASE, ROOT_PASSPHRASE


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match
    return match.group(1)


def _initialized_app(tmp_path):
    settings = Settings(
        state_dir=tmp_path / "test-web-state",
        public_dir=tmp_path / "test-web-public",
        test_mode=True,
    )
    app = create_app(settings)
    service = app.state.service
    setup = service.setup(
        SetupRequest(
            identity=PKIIdentity(
                country="US",
                state_or_province="Virginia",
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


def test_security_headers_csrf_and_one_time_secret(tmp_path):
    app, service, setup = _initialized_app(tmp_path)
    try:
        with TestClient(app) as client:
            page = client.get("/issue")
            assert page.status_code == 200
            assert 'value="Web Test Organization" readonly' in page.text
            assert page.headers["cache-control"].startswith("no-store")
            assert "default-src 'none'" in page.headers["content-security-policy"]
            assert page.headers["x-frame-options"] == "DENY"

            rejected = client.post("/issue", data={})
            assert rejected.status_code == 403
            oversized = client.post(
                "/issue",
                content=b"x" * 524289,
                headers={"content-type": "application/x-www-form-urlencoded"},
            )
            assert oversized.status_code == 413
            assert oversized.headers["cache-control"].startswith("no-store")

            token = _csrf(page.text)
            response = client.post(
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
            next_page = client.get("/certificates")
            assert "-----BEGIN ENCRYPTED PRIVATE KEY-----" not in next_page.text

        for root in (service.settings.state_dir, service.settings.public_dir):
            for path in root.rglob("*"):
                if path.is_file():
                    assert b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in path.read_bytes()
    finally:
        setup.wipe()


def test_non_loopback_authentication(tmp_path):
    password = "Administrator-Test-Passphrase-2026!"
    settings = Settings(
        state_dir=tmp_path / "auth-state",
        public_dir=tmp_path / "auth-public",
        bind_host="0.0.0.0",
        external_url="https://pki-admin.example.test",
        admin_username="pki-admin",
        admin_password_hash=hash_admin_password(password),
        session_secret="test-session-secret-value-that-is-long-enough",
    )
    app = create_app(settings)
    with TestClient(app, base_url="https://pki-admin.example.test") as client:
        login = client.get("/login")
        token = _csrf(login.text)
        wrong = client.post(
            "/login",
            data={"csrf_token": token, "username": "pki-admin", "password": "wrong"},
        )
        assert wrong.status_code == 401
        token = _csrf(wrong.text)
        accepted = client.post(
            "/login",
            data={"csrf_token": token, "username": "pki-admin", "password": password},
            follow_redirects=False,
        )
        assert accepted.status_code == 303
        cookie = accepted.headers["set-cookie"].lower()
        assert "httponly" in cookie
        assert "samesite=strict" in cookie
        assert "secure" in cookie


def test_demo_has_all_required_states_and_no_keys(tmp_path):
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
    signer_id = next(item["id"] for item in inventory if item["role"] == "signer")
    with TestClient(app) as client:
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
            response = client.get(path)
            assert response.status_code == 200, path
    for path in output.rglob("*"):
        if path.is_file():
            assert b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in path.read_bytes()
