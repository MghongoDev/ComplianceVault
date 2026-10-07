from pathlib import Path

import pytest
from cryptography.fernet import Fernet, InvalidToken

from governance.encryption import (
    decrypt_value,
    encrypt_value,
    load_or_create_key,
)


def test_encrypt_decrypt_round_trip(tmp_path: Path):
    cipher = Fernet(load_or_create_key(tmp_path / "k.key"))
    token = encrypt_value("123-45-6789", cipher)
    assert token != "123-45-6789"
    assert decrypt_value(token, cipher) == "123-45-6789"


def test_encrypt_none_stays_none(tmp_path: Path):
    cipher = Fernet(load_or_create_key(tmp_path / "k.key"))
    assert encrypt_value(None, cipher) is None
    assert decrypt_value(None, cipher) is None


def test_key_file_is_reused_not_regenerated(tmp_path: Path):
    key_path = tmp_path / "k.key"
    first = load_or_create_key(key_path)
    second = load_or_create_key(key_path)
    assert first == second


def test_decrypt_with_wrong_key_fails_clearly(tmp_path: Path):
    cipher_a = Fernet(load_or_create_key(tmp_path / "a.key"))
    cipher_b = Fernet(load_or_create_key(tmp_path / "b.key"))
    token = encrypt_value("secret", cipher_a)
    with pytest.raises(InvalidToken):
        decrypt_value(token, cipher_b)
