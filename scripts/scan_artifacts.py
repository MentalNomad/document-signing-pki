from __future__ import annotations

import argparse
import sys
from pathlib import Path

MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
)
FORBIDDEN_SUFFIXES = {".key", ".p12", ".pfx"}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", nargs="+", type=Path)
    arguments = parser.parse_args()
    findings: list[str] = []
    for root in arguments.paths:
        for path in [root] if root.is_file() else root.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix.lower() in FORBIDDEN_SUFFIXES or path.name.endswith(".key.pem"):
                findings.append(f"forbidden secret-file extension: {path}")
                continue
            data = path.read_bytes()
            if any(marker in data for marker in MARKERS):
                findings.append(f"private-key marker: {path}")
    if findings:
        print("\n".join(findings), file=sys.stderr)
        raise SystemExit(1)
    print("artifact scan passed")


if __name__ == "__main__":
    main()
