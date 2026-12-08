"""Credential encryption and session-cookie tests.

Covers ciphertext at rest, transparent decryption, the legacy plaintext
backfill, the wrong-key failure, and the Secure cookie flag with and without
SESSION_COOKIE_SECURE.
"""

from __future__ import annotations

import importlib

import pytest
from sqlalchemy import text

from src import crypto
from src.models import AppSetting, SSHKey, Server, User
from src.security import hash_password

PRIVATE_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"


def _make_server(db, name="web1", password="pw-1", sudo_password="sudo-1"):
    server = Server(
        name=name,
        host="10.0.0.5",
        port=22,
        username="root",
        auth_method="password",
        password=password,
        sudo_password=sudo_password,
    )
    db.add(server)
    db.commit()
    return server.id


def _raw_server_credentials(db, server_id):
    return db.execute(
        text("SELECT password, sudo_password FROM servers WHERE id = :id"), {"id": server_id}
    ).one()


# --- crypto primitives -------------------------------------------------------


def test_encrypt_roundtrip_and_idempotence():
    token = crypto.encrypt_secret("hunter2")
    assert token.startswith("enc:v1:")
    assert token != "hunter2"
    assert crypto.decrypt_secret(token) == "hunter2"
    assert crypto.encrypt_secret(token) == token


def test_empty_and_none_pass_through():
    assert crypto.encrypt_secret("") == ""
    assert crypto.encrypt_secret(None) is None
    assert crypto.decrypt_secret("") == ""
    assert crypto.decrypt_secret(None) is None


def test_legacy_plaintext_passes_through():
    assert crypto.decrypt_secret("plain-legacy") == "plain-legacy"


def test_wrong_key_fails_loudly():
    token = crypto.encrypt_secret("hunter2")
    original = crypto._fernet
    crypto._fernet = crypto.Fernet(crypto.base64.urlsafe_b64encode(b"y" * 32))
    try:
        with pytest.raises(ValueError, match="ENCRYPTION_KEY"):
            crypto.decrypt_secret(token)
    finally:
        crypto._fernet = original


def test_placeholder_key_is_rejected(monkeypatch):
    import src.config as config

    monkeypatch.setitem(config._CONF, "ENCRYPTION_KEY", "replace-with-encryption-key")
    with pytest.raises(RuntimeError, match="placeholder"):
        crypto.validate_key_configuration()


# --- database columns --------------------------------------------------------


def test_server_credentials_are_ciphertext_at_rest(db):
    server_id = _make_server(db)
    raw_password, raw_sudo = _raw_server_credentials(db, server_id)

    assert raw_password.startswith("enc:v1:")
    assert raw_sudo.startswith("enc:v1:")
    assert raw_password != "pw-1"
    assert raw_sudo != "sudo-1"


def test_server_credentials_decrypt_transparently(db):
    server_id = _make_server(db)

    db.expire_all()
    server = db.get(Server, server_id)
    assert server.password == "pw-1"
    assert server.sudo_password == "sudo-1"

    # A commit expires the attributes; the deferred column is re-read and decrypted.
    db.commit()
    assert server.password == "pw-1"


def test_ssh_private_key_is_ciphertext_at_rest(db):
    key = SSHKey(name="k1", private_key=PRIVATE_KEY, public_key="ssh-rsa AAAA", key_type="rsa")
    db.add(key)
    db.commit()

    raw = db.execute(text("SELECT private_key FROM ssh_keys WHERE id = :id"), {"id": key.id}).scalar()
    assert raw.startswith("enc:v1:")
    assert "PRIVATE KEY" not in raw

    db.expire_all()
    assert db.get(SSHKey, key.id).private_key == PRIVATE_KEY


def test_smtp_password_is_ciphertext_at_rest(db, app_module):
    app_module.set_smtp_password(db, "smtp-secret")
    db.commit()

    stored = db.query(AppSetting).filter(AppSetting.key == app_module.SMTP_PASSWORD_SETTING_KEY).one().value
    assert stored.startswith("enc:v1:")
    assert stored != "smtp-secret"
    assert app_module.get_smtp_password(db) == "smtp-secret"


def test_legacy_plaintext_credentials_are_backfilled(db, app_module):
    server_id = _make_server(db)
    key = SSHKey(name="k1", private_key=PRIVATE_KEY, public_key="ssh-rsa AAAA", key_type="rsa")
    db.add(key)
    db.commit()
    key_id = key.id

    db.execute(
        text("UPDATE servers SET password = 'legacy-pw', sudo_password = 'legacy-sudo' WHERE id = :id"),
        {"id": server_id},
    )
    db.execute(text("UPDATE ssh_keys SET private_key = 'legacy-key' WHERE id = :id"), {"id": key_id})
    db.commit()

    app_module.encrypt_legacy_credentials(db)
    db.expire_all()

    raw_password, raw_sudo = _raw_server_credentials(db, server_id)
    raw_key = db.execute(text("SELECT private_key FROM ssh_keys WHERE id = :id"), {"id": key_id}).scalar()
    assert raw_password.startswith("enc:v1:")
    assert raw_sudo.startswith("enc:v1:")
    assert raw_key.startswith("enc:v1:")

    assert db.get(Server, server_id).password == "legacy-pw"
    assert db.get(Server, server_id).sudo_password == "legacy-sudo"
    assert db.get(SSHKey, key_id).private_key == "legacy-key"


def test_backfill_leaves_encrypted_rows_untouched(db, app_module):
    server_id = _make_server(db)
    before = _raw_server_credentials(db, server_id)

    app_module.encrypt_legacy_credentials(db)
    db.commit()

    after = _raw_server_credentials(db, server_id)
    assert after == before


# --- session cookie ----------------------------------------------------------


def _ensure_admin(db):
    if not db.query(User).filter(User.username == "admin").first():
        db.add(
            User(
                username="admin",
                password_hash=hash_password("password123"),
                is_admin=True,
                enabled=True,
                email="",
            )
        )
        db.commit()


def test_session_cookie_is_secure_by_default(client, db):
    _ensure_admin(db)

    response = client.post(
        "/login", data={"username": "admin", "password": "password123"}, follow_redirects=False
    )
    assert response.status_code == 303
    cookie = response.headers["set-cookie"].lower()
    assert "secure" in cookie
    assert "httponly" in cookie

    # Browsers refuse to send that cookie back over plain HTTP.
    assert client.get("/dashboard", follow_redirects=False).status_code == 303


def test_session_cookie_secure_opt_out(monkeypatch):
    """SESSION_COOKIE_SECURE=false keeps plain-HTTP deployments usable."""
    import src.config as config
    import src.main as main

    monkeypatch.setitem(config._CONF, "SESSION_COOKIE_SECURE", "false")
    reloaded = importlib.reload(main)
    reloaded.ensure_schema_columns = lambda: None
    try:
        from fastapi.testclient import TestClient

        with TestClient(reloaded.app) as insecure_client:
            db = reloaded.SessionLocal()
            _ensure_admin(db)
            db.close()

            response = insecure_client.post(
                "/login",
                data={"username": "admin", "password": "password123"},
                follow_redirects=False,
            )
            assert response.status_code == 303
            cookie = response.headers["set-cookie"].lower()
            assert "secure" not in cookie
            assert insecure_client.get("/dashboard").status_code == 200
    finally:
        monkeypatch.undo()
        importlib.reload(main)
