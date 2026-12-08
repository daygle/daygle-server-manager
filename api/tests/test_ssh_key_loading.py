"""Regression tests for load_private_key_for_ssh.

paramiko 5 removed ``DSSKey``. The helper used to reference it directly while
building its loader list, so every key-based SSH path (update jobs, health
checks, the connection test, SFTP and the terminal) raised
``AttributeError: module 'paramiko' has no attribute 'DSSKey'`` before a single
loader was tried. These tests load each supported key type and make sure junk
input is reported as ValueError instead.
"""

from __future__ import annotations

import paramiko
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from src.ssh_updater import load_private_key_for_ssh


def _pem(private_key, key_format) -> str:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=key_format,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()


def _openssh_public_key(private_key) -> str:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH,
    ).decode()


def _rsa_key():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, _pem(private_key, serialization.PrivateFormat.TraditionalOpenSSL)


def _ecdsa_key():
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key, _pem(private_key, serialization.PrivateFormat.TraditionalOpenSSL)


def _ed25519_key():
    private_key = ed25519.Ed25519PrivateKey.generate()
    # Ed25519 keys only exist in the OpenSSH private key format.
    return private_key, _pem(private_key, serialization.PrivateFormat.OpenSSH)


@pytest.mark.parametrize(
    ("build_key", "key_name", "expected_type"),
    [
        (_rsa_key, "ssh-rsa", paramiko.RSAKey),
        (_ecdsa_key, "ecdsa-sha2-nistp256", paramiko.ECDSAKey),
        (_ed25519_key, "ssh-ed25519", paramiko.Ed25519Key),
    ],
)
def test_loads_supported_private_key_types(build_key, key_name, expected_type):
    private_key, pem = build_key()
    assert "PRIVATE KEY" in pem

    loaded = load_private_key_for_ssh(pem)

    assert isinstance(loaded, expected_type)
    assert loaded.get_name() == key_name
    assert f"{key_name} {loaded.get_base64()}" == _openssh_public_key(private_key)


def test_loading_works_when_paramiko_has_no_dsskey(monkeypatch):
    """The loader list must not require paramiko.DSSKey to exist."""
    monkeypatch.delattr(paramiko, "DSSKey", raising=False)
    _, pem = _rsa_key()

    loaded = load_private_key_for_ssh(pem)

    assert isinstance(loaded, paramiko.RSAKey)


@pytest.mark.parametrize(
    "junk",
    [
        "",
        "not a private key",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nbm90LWEta2V5\n-----END OPENSSH PRIVATE KEY-----",
    ],
)
def test_unsupported_input_raises_value_error(junk):
    with pytest.raises(ValueError, match="Unsupported private key format"):
        load_private_key_for_ssh(junk)
