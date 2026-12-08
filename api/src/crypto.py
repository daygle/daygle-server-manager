"""Encryption helpers for credentials stored in the database.

Server passwords, sudo passwords, SSH private keys and the SMTP password are
written as Fernet (AES-128-CBC + HMAC-SHA256) ciphertext with an ``enc:v1:``
tag. Values written before encryption existed have no tag and are returned
unchanged, so they keep working until the startup backfill rewrites them.
"""

from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import get_setting

ENCRYPTED_PREFIX = "enc:v1:"
_KEY_SALT = b"daygle-server-manager"
_KEY_INFO = b"credential-encryption-v1"

# Placeholders shipped in the example config: encrypting with a publicly known
# key would be worthless, so the app refuses to start with them.
INSECURE_ENCRYPTION_KEYS = {
    "replace-with-encryption-key",
    "change-me-in-production",
}

_fernet: Fernet | None = None


def validate_key_configuration() -> None:
    """Fail fast when ENCRYPTION_KEY is still a shipped placeholder."""
    configured = (get_setting("ENCRYPTION_KEY", "") or "").strip()
    if configured in INSECURE_ENCRYPTION_KEYS:
        raise RuntimeError(
            "ENCRYPTION_KEY is still set to the example placeholder. Generate one with "
            "`openssl rand -hex 32`, or remove the setting to derive it from SESSION_SECRET."
        )


def _build_key() -> bytes:
    validate_key_configuration()
    configured = (get_setting("ENCRYPTION_KEY", "") or "").strip()
    if configured:
        try:
            candidate = base64.urlsafe_b64decode(configured.encode())
        except (TypeError, ValueError):
            candidate = b""
        if len(candidate) == 32:
            return configured.encode()
        # Any other passphrase is hashed down to a 32-byte key.
        return base64.urlsafe_b64encode(hashlib.sha256(configured.encode()).digest())

    # Existing installations have no ENCRYPTION_KEY, so derive a stable key from
    # SESSION_SECRET. Changing either value makes stored credentials unreadable.
    secret = get_setting("SESSION_SECRET", "")
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=_KEY_SALT, info=_KEY_INFO).derive(
        secret.encode()
    )
    return base64.urlsafe_b64encode(derived)


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        _fernet = Fernet(_build_key())
    return _fernet


def is_encrypted(value: str | None) -> bool:
    return bool(value) and str(value).startswith(ENCRYPTED_PREFIX)


def encrypt_secret(value: str | None) -> str | None:
    """Encrypt a credential. Empty values and existing ciphertext pass through."""
    if not value or is_encrypted(value):
        return value
    token = _get_fernet().encrypt(str(value).encode()).decode()
    return f"{ENCRYPTED_PREFIX}{token}"


def decrypt_secret(value: str | None) -> str | None:
    """Return the plaintext for a stored credential.

    Untagged values are legacy plaintext and are returned as-is. Tagged values
    that cannot be decrypted raise ``ValueError`` so the failure is visible
    instead of silently sending a bogus credential to a server.
    """
    if not value or not is_encrypted(value):
        return value
    token = str(value)[len(ENCRYPTED_PREFIX) :]
    try:
        return _get_fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise ValueError(
            "Stored credential could not be decrypted: ENCRYPTION_KEY (or SESSION_SECRET "
            "when ENCRYPTION_KEY is unset) changed since it was saved. Re-enter the credential."
        ) from exc
