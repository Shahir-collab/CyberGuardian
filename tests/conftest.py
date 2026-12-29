"""Shared pytest fixtures with isolated per-session temporary SQLite database."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Configure isolated temporary test database BEFORE any `app.*` module is imported
_TEST_TMP_DIR = Path(tempfile.mkdtemp(prefix="cg_pytest_"))
_TEST_DB_PATH = _TEST_TMP_DIR / "test_cyberguardian.db"
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_PATH.as_posix()}"
os.environ["CYBERGUARDIAN_JWT_SECRET"] = "test_jwt_secret_key_for_pytest_suite_32bytes_min"
os.environ["CYBERGUARDIAN_FERNET_KEY"] = "ZmDfcTF7_60GrrY167zsiPd67pEvs0aGOv2oasOM1Pg="


@pytest.fixture(scope="session")
def client():
    from app.bootstrap import ensure_admin_user, init_db
    from app.database import SessionLocal, engine
    from main import app

    init_db()
    with SessionLocal() as db:
        ensure_admin_user(db, "pytest_admin", "pytest_admin@cyberguardian.local", "AdminPass#2026!")

    with TestClient(app) as tc:
        yield tc

    engine.dispose()
    shutil.rmtree(_TEST_TMP_DIR, ignore_errors=True)
