"""Test configuration.

The application reads its configuration and database URL at import time, so the
overrides below must be applied before ``src.main`` is imported.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

import pytest

API_ROOT = Path(__file__).resolve().parents[1]
if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))

import src.config as config  # noqa: E402  (import order is deliberate)

_TMP_DIR = Path(tempfile.mkdtemp(prefix="daygle-tests-"))
config._CONF.clear()
config._CONF.update(
    {
        "SESSION_SECRET": "test-session-secret-0123456789abcdef",
        "SESSION_COOKIE_SECURE": "true",
        "DATABASE_URL": f"sqlite:///{_TMP_DIR / 'test.db'}",
    }
)


@pytest.fixture(scope="session")
def app_module():
    import src.main as main

    # ensure_schema_columns() only emits PostgreSQL DDL; SQLite tables come from create_all.
    main.ensure_schema_columns = lambda: None
    main.Base.metadata.create_all(bind=main.engine)
    return main


@pytest.fixture()
def db(app_module):
    app_module.Base.metadata.drop_all(bind=app_module.engine)
    app_module.Base.metadata.create_all(bind=app_module.engine)
    session = app_module.SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture(scope="session")
def client(app_module):
    from fastapi.testclient import TestClient

    with TestClient(app_module.app) as test_client:
        yield test_client
