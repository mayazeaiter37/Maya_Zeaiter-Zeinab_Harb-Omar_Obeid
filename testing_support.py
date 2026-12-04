# Shared pytest fixtures for the Sprint II service test suites
# Maya Zeaiter
#
# Tests NEVER touch security_system.db: a seeded template database is built once per test session in a
# temporary folder and copied to a fresh file for every test, so tests are isolated and fast.
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

_TMP = tempfile.mkdtemp(prefix="secir-tests-")
os.environ["APP_ENV"] = "testing"
os.environ["SECURITY_DB_PATH"] = os.path.join(_TMP, "template.db")  # before database.py is imported

import pytest  # noqa: E402

import database  # noqa: E402
import seed  # noqa: E402

PASSWORDS = {"admin_maya": "Admin@1234", "analyst_karim": "Analyst@1234", "analyst_lina": "Analyst@1234",
             "user_rami": "User@1234", "auditor_sara": "Auditor@1234", "user_suspended": "User@1234"}


@pytest.fixture(scope="session")
def template_db():
    path = os.path.join(_TMP, "template.db")
    database.DB_PATH = path
    seed.DB_PATH = path
    seed.seed()
    return path


@pytest.fixture
def db_path(template_db, tmp_path, monkeypatch):
    """A fresh copy of the seeded database for one test."""
    path = str(tmp_path / "test.db")
    shutil.copy(template_db, path)
    monkeypatch.setattr(database, "DB_PATH", path)
    return path


@pytest.fixture
def db(db_path):
    conn = database.connect_to_db()
    yield conn
    conn.close()


class Api:
    """Wraps the Flask test client of ONE service app. Tokens are minted with the app's own signing key
    (exactly what POST /users/login returns), so services without the login route can still be tested."""

    def __init__(self, app):
        self.app = app
        self.client = app.test_client()

    def token(self, username, mfa=False):
        from common import generate_token
        conn = database.connect_to_db()
        try:
            row = conn.execute("SELECT user_id, role FROM users WHERE username = ?", (username,)).fetchone()
        finally:
            conn.close()
        with self.app.app_context():
            return generate_token(dict(row), mfa=mfa)

    def call(self, method, url, who=None, mfa=False, headers=None, **kwargs):
        headers = dict(headers or {})
        if who:
            headers["Authorization"] = f"Bearer {self.token(who, mfa)}"
        return getattr(self.client, method)(url, headers=headers, **kwargs)
