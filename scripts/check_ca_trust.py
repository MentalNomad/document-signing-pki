"""Check system and Python bundles for roots affected by the eMudhra incident."""

import hashlib
import importlib
import json
import ssl
import sys
from pathlib import Path

AFFECTED_ROOTS = {
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b": "emSign ECC Root CA - G3",
    "d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4": "AAA Certificate Services",
    "7dd78d5f4f13459a83dff9abbba62edbaf6f2d102bf257fd712f4d9f2746ed8d": "emSign Root TLS CA - G3",
    "f2edaaff3d9b701fb4d14c9f285f8c0bad90fc3bcc1fa07d47f4718edaba34a5": "emSign Root CS CA - G3",
}


def affected_roots(context: ssl.SSLContext) -> list[str]:
    return sorted(
        {
            AFFECTED_ROOTS[digest]
            for cert in context.get_ca_certs(binary_form=True)
            if (digest := hashlib.sha256(cert).hexdigest()) in AFFECTED_ROOTS
        }
    )


def main() -> int:
    context = ssl.create_default_context()
    capath = ssl.get_default_verify_paths().capath
    if capath:
        for path in Path(capath).glob("*.pem"):
            context.load_verify_locations(cafile=str(path))
    report = {"python": sys.executable, "bundles": {"system": affected_roots(context)}}
    for name in ("certifi", "pip._vendor.certifi"):
        try:
            module = importlib.import_module(name)
        except ModuleNotFoundError:
            # The static publication image does not use certifi. A missing
            # library is not a trusted CA store; inspect it whenever present.
            continue
        report["bundles"][name] = affected_roots(ssl.create_default_context(cafile=module.where()))
    print(json.dumps(report, indent=2))
    return int(any(report["bundles"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
