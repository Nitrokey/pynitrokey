"""Tests for the NetHSM commands that do not need a running NetHSM."""

import sys
from typing import Iterator
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner, Result
from nethsm import KeyMechanism, KeyType

from pynitrokey.cli.nethsm import nethsm as nethsmgrp


@pytest.fixture
def client() -> Iterator[MagicMock]:
    # pynitrokey.cli.nethsm is shadowed by the command group with the same name
    module = sys.modules["pynitrokey.cli.nethsm"]
    with patch.object(module, "NetHSM") as cls:
        yield cls.return_value


def run(args: list[str], input: str = "") -> Result:
    args = ["--host", "localhost", "--username", "admin", "--password", "adminadmin"] + args
    return CliRunner().invoke(nethsmgrp, args, input=input)


@pytest.mark.parametrize(
    ("key_type", "input", "mechanisms"),
    [
        (KeyType.RSA, "RSA_Signature_PKCS1\n\n", [KeyMechanism.RSA_SIGNATURE_PKCS1]),
        (KeyType.CURVE25519, "", [KeyMechanism.EDDSA_SIGNATURE]),
        (KeyType.EC_P256, "", [KeyMechanism.ECDSA_SIGNATURE]),
        (KeyType.EC_P384, "", [KeyMechanism.ECDSA_SIGNATURE]),
        (KeyType.EC_P521, "", [KeyMechanism.ECDSA_SIGNATURE]),
        (KeyType.EC_P256K1, "BIP340_Signature\n\n", [KeyMechanism.BIP340_SIGNATURE]),
        (KeyType.BRAINPOOL_P256, "", [KeyMechanism.ECDSA_SIGNATURE]),
        (KeyType.BRAINPOOL_P384, "", [KeyMechanism.ECDSA_SIGNATURE]),
        (KeyType.BRAINPOOL_P512, "", [KeyMechanism.ECDSA_SIGNATURE]),
        (
            KeyType.GENERIC,
            "AES_Encryption_CBC\nAES_Decryption_CBC\n\n",
            [KeyMechanism.AES_ENCRYPTION_CBC, KeyMechanism.AES_DECRYPTION_CBC],
        ),
    ],
)
def test_generate_key_prompts_for_mechanisms(
    client: MagicMock, key_type: KeyType, input: str, mechanisms: list[KeyMechanism]
) -> None:
    result = run(["generate-key", "--type", key_type.value, "--length", "256"], input=input)

    assert result.exit_code == 0, result.output
    client.generate_key.assert_called_once_with(key_type, mechanisms, 256, None, None)


@pytest.mark.parametrize("current_passphrase", ["", "backupbackup"])
def test_set_backup_passphrase_does_not_prompt(client: MagicMock, current_passphrase: str) -> None:
    result = run(
        [
            "set-backup-passphrase",
            "--force",
            "--new-passphrase",
            "newpassphrase",
            "--current-passphrase",
            current_passphrase,
        ]
    )

    assert result.exit_code == 0, result.output
    client.set_backup_passphrase.assert_called_once_with(
        new_passphrase="newpassphrase", current_passphrase=current_passphrase
    )
