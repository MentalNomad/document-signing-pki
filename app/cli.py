from __future__ import annotations

import argparse
import getpass
import secrets
import sys
from datetime import timedelta
from pathlib import Path

import uvicorn

from app.config import ConfigurationError, Settings
from app.crypto import PKIIdentity, SignerIdentity, utc_now, wipe
from app.security import hash_admin_password
from app.service import IssueRequest, PKIService, SetupRequest


def main() -> None:
    parser = argparse.ArgumentParser(prog="document-signing-pki")
    subcommands = parser.add_subparsers(dest="command", required=True)

    serve = subcommands.add_parser("serve", help="run the administrative service")
    serve.add_argument("--reload", action="store_true", help="development reload")

    subcommands.add_parser("hash-password", help="interactively create an Argon2 admin hash")

    demo = subcommands.add_parser("demo", help="create a complete disposable test PKI")
    demo.add_argument("--output", type=Path, default=Path("test-output"))
    demo.add_argument("--fast", action="store_true", help="use smaller test-only RSA keys")

    subcommands.add_parser("verify-store", help="verify the state checksum and invariants")
    subcommands.add_parser("rebuild-publication", help="rebuild all public artifacts")
    root_crl = subcommands.add_parser(
        "refresh-root-crl", help="refresh the Root CRL on a disconnected CA system"
    )
    root_crl.add_argument(
        "--offline",
        action="store_true",
        help="required acknowledgement that the system is disconnected",
    )

    arguments = parser.parse_args()
    try:
        if arguments.command == "serve":
            settings = Settings.from_env()
            uvicorn.run(
                "app.main:create_app",
                factory=True,
                host=settings.bind_host,
                port=settings.port,
                reload=arguments.reload,
                access_log=False,
                proxy_headers=settings.trust_forwarded_proto,
            )
        elif arguments.command == "hash-password":
            first = getpass.getpass("Administrator password: ")
            second = getpass.getpass("Confirm password: ")
            if first != second:
                raise ValueError("passwords do not match")
            print(hash_admin_password(first))
        elif arguments.command == "demo":
            create_demo(arguments.output, fast=arguments.fast)
        elif arguments.command == "verify-store":
            service = PKIService(Settings.from_env())
            service.require_settled_store()
            state = service.store.load()
            print(f"state revision {state['revision']} is valid")
            for row in service.inventory():
                if row["compromised_key"] and not row["revoked_at"]:
                    print(
                        f"warning: serial {row['serial_hex']} shares a compromised key "
                        "but is not revoked; review before use",
                        file=sys.stderr,
                    )
        elif arguments.command == "rebuild-publication":
            service = PKIService(Settings.from_env())
            service.rebuild_publication()
            print("Local public files rebuilt. Remote publication is unverified.")
        elif arguments.command == "refresh-root-crl":
            if not arguments.offline:
                raise ValueError("--offline acknowledgement is required")
            root_key = bytearray()
            passphrase = None
            try:
                if sys.stdin.isatty():
                    print(
                        "Paste the encrypted Root CA private key, then send EOF (Ctrl-D):",
                        file=sys.stderr,
                    )
                root_key = bytearray(sys.stdin.buffer.read(131073))
                if len(root_key) > 131072:
                    raise ValueError("Root private-key input exceeds the size limit")
                passphrase = bytearray(getpass.getpass("Root key passphrase: ").encode())
                service = PKIService(Settings.from_env())
                result = service.refresh_root_crl(
                    root_key_pem=root_key,
                    root_key_passphrase=passphrase,
                )
                print(f"Root CRL {result.crl_number:X} saved in local state.")
                print(f"Expected CRL SHA-256: {result.crl_fingerprint}")
                for warning in result.warnings:
                    print(f"warning: {warning}", file=sys.stderr)
                print("Remote publication is unverified. Verify each host independently.")
            finally:
                wipe(root_key)
                wipe(passphrase)
    except (ConfigurationError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2) from None


def create_demo(output: Path, *, fast: bool = False) -> None:
    root = output.resolve()
    if "test" not in root.name.lower():
        raise ValueError("demo output directory name must visibly contain 'test'")
    settings = Settings(
        state_dir=root / "test-state",
        public_dir=root / "test-public",
        test_mode=True,
    )
    settings.validate()
    service = PKIService(settings)
    if service.initialized:
        raise ValueError("the selected demo store already exists")

    root_secret = secrets.token_urlsafe(32)
    issuer_secret = secrets.token_urlsafe(32)
    setup = service.setup(
        SetupRequest(
            identity=PKIIdentity(
                country="US",
                state_or_province="Test State",
                locality="Test City",
                organization="Example Organization TEST PKI",
                root_common_name="Example Organization Disposable Test Root CA",
                issuing_common_name="Example Organization Disposable Test Document Signing CA",
                contact_email="pki-test@example.test",
                primary_host="pki-test.example.test",
                backup_host="pki-test-backup.example.test",
            ),
            root_passphrase=bytearray(root_secret.encode()),
            issuing_passphrase=bytearray(issuer_secret.encode()),
        ),
        root_key_size=2048 if fast else 4096,
        issuing_key_size=2048 if fast else 4096,
        # Keep the demo Root CRL within its 180-day lifetime while showing expired signers.
        ceremony_time=utc_now() - timedelta(days=90),
    )
    issued_ids: dict[str, int] = {}
    try:
        scenarios = (
            ("Secretary", "Demo Secretary", "secretary@example.test", 1095, utc_now()),
            (
                "President",
                "Demo President",
                "president@example.test",
                60,
                utc_now() - timedelta(days=50),
            ),
            (
                "Treasurer",
                "Demo Treasurer",
                "treasurer@example.test",
                30,
                utc_now() - timedelta(days=40),
            ),
            ("Assistant Secretary", "Demo Revoked Signer", "revoked@example.test", 730, utc_now()),
        )
        for role, name, email, validity, issuance_time in scenarios:
            result = service.issue_signer(
                IssueRequest(
                    signer=SignerIdentity(
                        common_name=name,
                        email=email,
                        organizational_unit=role,
                        signer_role=role,
                    ),
                    validity_days=validity,
                    issuing_key_pem=bytearray(setup.private_keys["issuing-ca-private-key.pem"]),
                    issuing_key_passphrase=bytearray(issuer_secret.encode()),
                    output_key_passphrase=bytearray(secrets.token_urlsafe(24).encode()),
                    issuance_time=issuance_time,
                    signer_key_size=2048 if fast else 3072,
                )
            )
            issued_ids[role] = result.certificate_id or 0
            result.wipe()
        service.revoke_signers(
            [issued_ids["Assistant Secretary"]],
            "cessationOfOperation",
            issuing_key_pem=bytearray(setup.private_keys["issuing-ca-private-key.pem"]),
            issuing_key_passphrase=bytearray(issuer_secret.encode()),
        )
    finally:
        setup.wipe()

    counts: dict[str, int] = {}
    for item in service.inventory():
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    print(f"created disposable test PKI at {root}")
    print("status counts: " + ", ".join(f"{key}={value}" for key, value in sorted(counts.items())))


if __name__ == "__main__":
    main()
