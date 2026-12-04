# Database connection helpers (SQLite)
# Maya Zeaiter
import os
import sqlite3

from config import BASE_DIR, get_setting, load_env_files

# Sprint II: the database location comes from configuration (environment, .env file or Docker volume)
load_env_files(os.environ.get("APP_ENV", "development"))
DB_PATH = get_setting("SECURITY_DB_PATH", os.path.join(BASE_DIR, "security_system.db"))
SCHEMA_PATH = os.path.join(BASE_DIR, "schema.sql")
BUSY_TIMEOUT_SECONDS = 5  # several containers share one SQLite file; wait for a lock instead of failing at once


def connect_to_db():
    conn = sqlite3.connect(DB_PATH, timeout=BUSY_TIMEOUT_SECONDS)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """Create every table from schema.sql (safe to run more than once)."""
    conn = connect_to_db()
    try:
        with open(SCHEMA_PATH, "r") as f:
            conn.executescript(f.read())
        conn.commit()
    finally:
        conn.close()
