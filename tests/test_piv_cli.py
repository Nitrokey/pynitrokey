"""Tests for the PIV commands that do not need a device."""

import datetime
import sys
from pathlib import Path
from typing import Iterator
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, pkcs12

from pynitrokey.cli.nk3 import nk3

pytest.importorskip("smartcard")


@pytest.fixture
def piv_app() -> Iterator[MagicMock]:
    # pynitrokey.cli.nk3.piv is shadowed by the command group with the same name
    module = sys.modules["pynitrokey.cli.nk3.piv"]
    with patch.object(module, "PivApp") as cls:
        yield cls.return_value


@pytest.fixture(scope="module")
def private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def generate_certificate(key: rsa.RSAPrivateKey, serial_number: int) -> x509.Certificate:
    name = x509.Name.from_rfc4514_string("CN=CA,DC=example,DC=com")
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial_number)
        .not_valid_before(datetime.datetime(2000, 1, 1))
        .not_valid_after(datetime.datetime(2099, 1, 1))
        .sign(key, hashes.SHA256())
    )


@pytest.mark.parametrize(
    ("serial_number", "expected"),
    [
        (0x1234, "3412"),
        # odd number of hexadecimal digits
        (0x1, "01"),
        (0x12345, "452301"),
    ],
)
def test_get_windows_auth_mapping_serial_number(
    piv_app: MagicMock, private_key: rsa.RSAPrivateKey, serial_number: int, expected: str
) -> None:
    certificate = generate_certificate(private_key, serial_number)
    piv_app.cert.return_value = certificate.public_bytes(Encoding.DER)

    result = CliRunner().invoke(nk3, ["piv", "--experimental", "get-windows-auth-mapping"])

    assert result.exit_code == 0, result.output
    assert f"X509:<I>DC=com,DC=example,CN=CA<SR>{expected}\n" in result.output


@pytest.mark.parametrize("use_stdin", [True, False])
def test_import_key_path(
    piv_app: MagicMock, private_key: rsa.RSAPrivateKey, tmp_path: Path, use_stdin: bool
) -> None:
    certificate = generate_certificate(private_key, 1)
    data = pkcs12.serialize_key_and_certificates(
        None, private_key, certificate, None, NoEncryption()
    )
    args = ["piv", "--experimental", "import-key"]
    if not use_stdin:
        path = tmp_path / "key.p12"
        path.write_bytes(data)
        args += ["--path", str(path)]

    result = CliRunner().invoke(nk3, args, input=data if use_stdin else None)

    assert result.exit_code == 0, result.output
    # one call for the private key and one for the certificate
    assert piv_app.send_receive.call_count == 2
