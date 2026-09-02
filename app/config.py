from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


class ConfigurationError(ValueError):
    """Raised when deployment settings violate a security invariant."""


@dataclass(frozen=True, slots=True)
class Settings:
    state_dir: Path
    public_dir: Path
    bind_host: str = "127.0.0.1"
    port: int = 8443
    environment: str = "development"
    test_mode: bool = False
    external_url: str | None = None
    trust_forwarded_proto: bool = False
    admin_username: str | None = None
    admin_password_hash: str | None = None
    session_secret: str | None = None
    maintenance_bundle_secret: str | None = None
    expiring_days: int = 60
    enable_initial_setup: bool = True

    @classmethod
    def from_env(cls) -> Settings:
        root = Path(os.environ.get("CORPSEC_DATA_ROOT", ".")).resolve()
        settings = cls(
            state_dir=Path(os.environ.get("CORPSEC_STATE_DIR", root / "state")).resolve(),
            public_dir=Path(os.environ.get("CORPSEC_PUBLIC_DIR", root / "pki-public")).resolve(),
            bind_host=os.environ.get("CORPSEC_BIND_HOST", "127.0.0.1"),
            port=int(os.environ.get("CORPSEC_PORT", "8443")),
            environment=os.environ.get("CORPSEC_ENVIRONMENT", "development"),
            test_mode=_bool_env("CORPSEC_TEST_MODE", False),
            external_url=os.environ.get("CORPSEC_EXTERNAL_URL") or None,
            trust_forwarded_proto=_bool_env("CORPSEC_TRUST_FORWARDED_PROTO", False),
            admin_username=os.environ.get("CORPSEC_ADMIN_USERNAME") or None,
            admin_password_hash=os.environ.get("CORPSEC_ADMIN_PASSWORD_HASH") or None,
            session_secret=os.environ.get("CORPSEC_SESSION_SECRET") or None,
            maintenance_bundle_secret=os.environ.get("CORPSEC_MAINTENANCE_BUNDLE_SECRET") or None,
            expiring_days=int(os.environ.get("CORPSEC_EXPIRING_DAYS", "60")),
            enable_initial_setup=_bool_env("CORPSEC_ENABLE_INITIAL_SETUP", True),
        )
        settings.validate()
        return settings

    @property
    def is_loopback(self) -> bool:
        if self.bind_host.lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(self.bind_host).is_loopback
        except ValueError:
            return False

    @property
    def authentication_enabled(self) -> bool:
        return bool(self.admin_username and self.admin_password_hash and self.session_secret)

    @property
    def bundle_integrity_secret(self) -> str | None:
        return self.maintenance_bundle_secret

    def validate(self) -> None:
        state = self.state_dir.resolve()
        public = self.public_dir.resolve()
        if state == public or state in public.parents or public in state.parents:
            raise ConfigurationError("state and public directories must not overlap")
        if self.port < 1 or self.port > 65535:
            raise ConfigurationError("port must be between 1 and 65535")
        if self.expiring_days < 1 or self.expiring_days > 366:
            raise ConfigurationError("expiring-days threshold is outside the allowed range")
        if self.test_mode and (
            "test" not in state.name.lower() or "test" not in public.name.lower()
        ):
            raise ConfigurationError(
                "test mode requires visibly test-specific storage directory names"
            )
        auth_values = (self.admin_username, self.admin_password_hash, self.session_secret)
        if any(auth_values) and not all(auth_values):
            raise ConfigurationError(
                "administrator username, password hash, and session secret must be configured together"
            )
        if self.maintenance_bundle_secret and len(self.maintenance_bundle_secret) < 32:
            raise ConfigurationError("maintenance bundle secret must be at least 32 characters")
        if not self.is_loopback:
            if not self.authentication_enabled:
                raise ConfigurationError(
                    "non-loopback binding requires username, password hash, and session secret"
                )
            if not self.external_url or urlparse(self.external_url).scheme != "https":
                raise ConfigurationError("non-loopback binding requires an HTTPS external URL")
        if self.environment == "production" and not self.is_loopback and not self.external_url:
            raise ConfigurationError("production LAN access requires an HTTPS external URL")


def _bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    if raw.lower() in {"1", "true", "yes", "on"}:
        return True
    if raw.lower() in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"{name} must be true or false")
