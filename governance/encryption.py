"""Reversible column-level encryption for restricted fields.

SSN-like IDs and payment tokens are encrypted, not masked: authorized roles
must be able to recover them through the justified, audit-logged path in
`governance.access_control`. The Fernet key lives in secrets/encryption.key,
which is gitignored — treat key loss as an incident (see ADR-0004).
"""

from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from governance import config

DEFAULT_KEY_PATH = config.PROJECT_ROOT / "secrets" / "encryption.key"

_cipher: Fernet | None = None


def load_or_create_key(key_path: str | Path | None = None) -> bytes:
    """Return the encryption key, generating and storing one if absent."""
    path = Path(key_path or DEFAULT_KEY_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_bytes()

    key = Fernet.generate_key()
    path.write_bytes(key)
    print(f"Generated new encryption key at {path} — treat it as a secret; never commit it.")
    return key


def get_cipher(key_path: str | Path | None = None) -> Fernet:
    """Return a cached Fernet cipher for the default key (or an explicit path)."""
    global _cipher
    if key_path is None and _cipher is not None:
        return _cipher
    cipher = Fernet(load_or_create_key(key_path))
    if key_path is None:
        _cipher = cipher
    return cipher


def encrypt_value(value: str | None, cipher: Fernet | None = None) -> str | None:
    """Encrypt a value. None passes through so nulls stay nulls."""
    if value is None:
        return None
    cipher = cipher or get_cipher()
    return cipher.encrypt(value.encode()).decode()


def decrypt_value(token: str | None, cipher: Fernet | None = None) -> str | None:
    """Decrypt a value. Raises InvalidToken for ciphertext from a different key."""
    if token is None:
        return None
    cipher = cipher or get_cipher()
    try:
        return cipher.decrypt(token.encode()).decode()
    except InvalidToken as error:
        raise InvalidToken(
            "Decryption failed: the ciphertext was not produced by the current key. "
            "If the key was rotated or lost, the original values cannot be recovered."
        ) from error
