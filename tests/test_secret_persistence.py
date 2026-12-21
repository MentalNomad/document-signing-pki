from __future__ import annotations

import secrets
from pathlib import Path

from app.config import Settings
from app.crypto import PKIIdentity, SignerIdentity
from app.service import IssueRequest, PKIService, SetupRequest


def test_unique_canary_never_reaches_project_state_public_or_logs(tmp_path, caplog):
    canary = f"SECRET-CANARY-{secrets.token_hex(24)}"
    root_password = bytearray(f"root-{canary}".encode())
    issuer_password_text = f"issuer-{canary}"
    signer_password_text = f"signer-{canary}"
    pfx_password_text = f"pfx-{canary}"
    settings = Settings(
        state_dir=tmp_path / "test-canary-state",
        public_dir=tmp_path / "test-canary-public",
        test_mode=True,
    )
    service = PKIService(settings)
    setup = service.setup(
        SetupRequest(
            identity=PKIIdentity(
                country="US",
                state_or_province="Test State",
                locality="Canary Test",
                organization="Canary Test Organization",
                root_common_name="Canary Test Root CA",
                issuing_common_name="Canary Test Issuing CA",
                contact_email="canary@example.test",
                primary_host="canary-primary.example.test",
                backup_host="canary-backup.example.test",
            ),
            root_passphrase=root_password,
            issuing_passphrase=bytearray(issuer_password_text.encode()),
        ),
        root_key_size=2048,
        issuing_key_size=2048,
    )
    issued = service.issue_signer(
        IssueRequest(
            signer=SignerIdentity(
                common_name="Canary Signer",
                email="signer@example.test",
                organizational_unit="Corporate Secretary",
                signer_role="Secretary",
            ),
            validity_days=30,
            issuing_key_pem=bytearray(setup.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(issuer_password_text.encode()),
            output_key_passphrase=bytearray(signer_password_text.encode()),
            pkcs12_passphrase=bytearray(pfx_password_text.encode()),
        )
    )
    try:
        private_outputs = [bytes(value) for value in setup.private_keys.values()] + [
            bytes(value) for value in issued.private_keys.values()
        ]
        if issued.pkcs12_bytes:
            private_outputs.append(bytes(issued.pkcs12_bytes))
        roots = [Path.cwd(), settings.state_dir, settings.public_dir, tmp_path]
        excluded = {".git", ".venv", "__pycache__", ".pytest_cache", "test-runtime"}
        visited: set[Path] = set()
        for root in roots:
            for path in root.rglob("*"):
                if not path.is_file() or any(part in excluded for part in path.parts):
                    continue
                resolved = path.resolve()
                if resolved in visited:
                    continue
                visited.add(resolved)
                data = path.read_bytes()
                assert canary.encode() not in data, str(path)
                assert not any(secret in data for secret in private_outputs), str(path)
        assert canary not in caplog.text
    finally:
        setup.wipe()
        issued.wipe()
