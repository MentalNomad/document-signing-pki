import hashlib
import importlib.util
from pathlib import Path
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    "check_ca_trust", Path(__file__).resolve().parents[1] / "scripts" / "check_ca_trust.py"
)
assert spec is not None and spec.loader is not None
ca_trust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ca_trust)


def test_root_fingerprints_are_sha256():
    for digest in ca_trust.AFFECTED_ROOTS:
        assert len(bytes.fromhex(digest)) == 32


def test_detects_root_by_fingerprint():
    certificate = b"test DER certificate"
    context = Mock()
    context.get_ca_certs.return_value = [certificate, certificate, b"unaffected"]
    with patch.dict(
        ca_trust.AFFECTED_ROOTS,
        {hashlib.sha256(certificate).hexdigest(): "Affected"},
        clear=True,
    ):
        assert ca_trust.affected_roots(context) == ["Affected"]
    context.get_ca_certs.assert_called_once_with(binary_form=True)


def test_clean_roots():
    context = Mock()
    context.get_ca_certs.return_value = [b"unaffected"]
    assert ca_trust.affected_roots(context) == []
