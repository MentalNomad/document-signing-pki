from __future__ import annotations

import pytest

from app.config import Settings
from app.crypto import PKIIdentity
from app.service import PKIService, SetupRequest

ROOT_PASSPHRASE = "Root-Test-Passphrase-2026!"
ISSUING_PASSPHRASE = "Issuing-Test-Passphrase-2026!"
MAINTENANCE_BUNDLE_SECRET = "Maintenance-Bundle-Test-Secret-2026!"


@pytest.fixture
def initialized_service(tmp_path, request):
    settings = Settings(
        state_dir=tmp_path / "test-state",
        public_dir=tmp_path / "test-public",
        test_mode=True,
        maintenance_bundle_secret=MAINTENANCE_BUNDLE_SECRET,
    )
    service = PKIService(settings)
    identity = PKIIdentity(
        country="US",
        state_or_province="Test State",
        locality="Test City",
        organization="Example Organization, Inc.",
        root_common_name="Example Organization Test Root CA 2026",
        issuing_common_name="Example Organization Test Document Signing CA 2026",
        contact_email="pki@example.test",
        primary_host="pki.example.test",
        backup_host=getattr(request, "param", "pki-backup.example.test"),
    )
    secrets = service.setup(
        SetupRequest(
            identity=identity,
            root_passphrase=bytearray(ROOT_PASSPHRASE.encode()),
            issuing_passphrase=bytearray(ISSUING_PASSPHRASE.encode()),
        ),
        root_key_size=2048,
        issuing_key_size=2048,
    )
    yield service, secrets
    secrets.wipe()
