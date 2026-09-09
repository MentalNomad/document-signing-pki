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
    trusted_hosts: tuple[str, ...] = ()
    admin_username: str | None = None
    admin_password_hash: str | None = None
    session_secret: str | None = None
    maintenance_bundle_secret: str | None = None
    recovery_pki_id: str | None = None
    recovery_checkpoint: str | None = None
    expiring_days: int = 60
    enable_initial_setup: bool = True
    enable_reset: bool = False

    @classmethod
    def from_env(cls) -> Settings:
        root = Path(os.environ.get("CORPSEC_DATA_ROOT", ".")).resolve()
        environment = os.environ.get("CORPSEC_ENVIRONMENT", "development")
        test_mode = _bool_env("CORPSEC_TEST_MODE", False)
        trusted_hosts = tuple(
            host.strip()
            for host in os.environ.get("CORPSEC_TRUSTED_HOSTS", "").split(",")
            if host.strip()
        )
        settings = cls(
            state_dir=Path(os.environ.get("CORPSEC_STATE_DIR", root / "state")).resolve(),
            public_dir=Path(os.environ.get("CORPSEC_PUBLIC_DIR", root / "pki-public")).resolve(),
            bind_host=os.environ.get("CORPSEC_BIND_HOST", "127.0.0.1"),
            port=int(os.environ.get("CORPSEC_PORT", "8443")),
            environment=environment,
            test_mode=test_mode,
            external_url=os.environ.get("CORPSEC_EXTERNAL_URL") or None,
            trust_forwarded_proto=_bool_env("CORPSEC_TRUST_FORWARDED_PROTO", False),
            trusted_hosts=trusted_hosts,
            admin_username=os.environ.get("CORPSEC_ADMIN_USERNAME") or None,
            admin_password_hash=os.environ.get("CORPSEC_ADMIN_PASSWORD_HASH") or None,
            session_secret=os.environ.get("CORPSEC_SESSION_SECRET") or None,
            maintenance_bundle_secret=os.environ.get("CORPSEC_MAINTENANCE_BUNDLE_SECRET") or None,
            recovery_pki_id=os.environ.get("CORPSEC_RECOVERY_PKI_ID") or None,
            recovery_checkpoint=os.environ.get("CORPSEC_RECOVERY_CHECKPOINT") or None,
            expiring_days=int(os.environ.get("CORPSEC_EXPIRING_DAYS", "60")),
            enable_initial_setup=_bool_env(
                "CORPSEC_ENABLE_INITIAL_SETUP", environment != "production"
            ),
            enable_reset=_bool_env("CORPSEC_ENABLE_RESET", test_mode),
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
        if self.environment not in {"development", "production"}:
            raise ConfigurationError("environment must be development or production")
        if self.environment == "production" and self.test_mode:
            raise ConfigurationError("production cannot run with test mode enabled")
        if self.environment == "production" and self.enable_reset:
            raise ConfigurationError("production cannot enable local reset")
        if self.environment == "production" and self.enable_initial_setup and self.external_url:
            raise ConfigurationError(
                "production initial setup cannot be enabled with an external admin URL"
            )
        if self.environment == "production" and not self.authentication_enabled:
            raise ConfigurationError("production requires administrator authentication")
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
            if not self.trusted_hosts:
                raise ConfigurationError("non-loopback binding requires trusted host names")
        if self.trust_forwarded_proto and not self.is_loopback:
            raise ConfigurationError(
                "forwarded-proto trust is only permitted when the app is loopback-bound"
            )
        for host in self.trusted_hosts:
            if not host or "/" in host or ":" in host or " " in host:
                raise ConfigurationError("trusted hosts must be bare host names")
        if self.environment == "production" and any("*" in host for host in self.trusted_hosts):
            raise ConfigurationError("production trusted hosts cannot contain wildcards")
        if self.recovery_pki_id is not None:
            compact = self.recovery_pki_id.replace(":", "")
            if len(compact) != 64 or any(
                character not in "0123456789abcdefABCDEF" for character in compact
            ):
                raise ConfigurationError("recovery PKI ID must be a SHA-256 fingerprint")
        if self.recovery_checkpoint is not None:
            revision, separator, digest = self.recovery_checkpoint.partition(":")
            if (
                not separator
                or not revision.isdigit()
                or int(revision) < 1
                or len(digest) != 64
                or any(character not in "0123456789abcdef" for character in digest)
            ):
                raise ConfigurationError(
                    "recovery checkpoint must have the form REVISION:lowercase-sha256"
                )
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
