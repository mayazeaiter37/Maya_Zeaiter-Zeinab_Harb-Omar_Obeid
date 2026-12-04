# Pytest suite for Service 5 - Security Audit Logging (Sprint II)
# Zeinab Harb
import pytest

import database
from service_factory import create_service_app
from testing_support import Api

USERS = {"admin": "admin_maya", "analyst": "analyst_karim", "regular": "user_rami", "auditor": "auditor_sara"}
TEST_CONFIG = {"RATE_LIMIT_ENABLED": False, "MFA_ENFORCE_ADMIN": False, "ENABLE_FAULT_INJECTION": True}


class RoleApi:
    """api("get", "/x", "admin") -> request with a token for that role (minted by testing_support.Api)."""

    def __init__(self, blueprints):
        self.api = Api(create_service_app("test", blueprints, developer="Zeinab Harb", overrides=TEST_CONFIG,
                                          init_database=False))
        self.client = self.api.client

    def __call__(self, method, url, role=None, **kwargs):
        return self.api.call(method, url, USERS[role] if role else None, **kwargs)

    def auth(self, role):
        """Authorization header, minted now (e.g. before the database is made unreachable)."""
        return {"Authorization": f"Bearer {self.api.token(USERS[role])}"}
from models import LogRepository


@pytest.fixture
def api(db_path):
    from logs_service import logs_bp
    return RoleApi([logs_bp])


@pytest.fixture
def add_logs(db):
    """Insert audit records directly: add_logs([(user_id, action, severity, service, timestamp), ...])."""
    def _add(rows):
        db.executemany("INSERT INTO logs (user_id, action_performed, description, severity_level, related_service, "
                       "timestamp) VALUES (?, ?, 'test record', ?, ?, ?)", rows)
        db.commit()
    return _add

LOG = {"user_id": 1, "action_performed": "firewall rule changed", "description": "Opened port 443",
       "severity_level": "Warning", "related_service": "Asset Management"}


# ---------------------------------------------------------------- validation (400)
@pytest.mark.parametrize("change, field", [
    ({"user_id": "one"}, "user_id"),
    ({"action_performed": "x!"}, "action_performed"),
    ({"severity_level": "Minor"}, "severity_level"),
    ({"related_service": "Coffee Machine"}, "related_service"),
    ({"description": ""}, "description"),
])
def test_create_log_rejects_invalid_fields(api, change, field):
    r = api("post", "/logs", "admin", json={**LOG, **change})
    assert r.status_code == 400
    assert field in r.get_json()["errors"]


def test_create_log_normalizes_action_and_returns_username(api):
    r = api("post", "/logs", "admin", json=LOG)
    assert r.status_code == 201
    data = r.get_json()["data"]
    assert data["action_performed"] == "FIREWALL_RULE_CHANGED"
    assert data["username"] == "admin_maya"
    assert r.get_json()["developer"] == "Zeinab Harb"


def test_create_log_for_unknown_user_is_404(api):
    assert api("post", "/logs", "admin", json={**LOG, "user_id": 999}).status_code == 404


# ---------------------------------------------------------------- business rules: audit logs are append-only
@pytest.mark.parametrize("method", ["put", "patch"])
def test_logs_cannot_be_modified(api, db, add_logs, method):
    add_logs([(1, "LOGIN_SUCCESS", "Information", "Users and Identity Management", "2026-12-01 08:00:00")])
    r = api(method, "/logs/1", "admin", json={"description": "tampered"})
    assert r.status_code == 405
    assert db.execute("SELECT COUNT(*) FROM logs WHERE action_performed = 'LOG_MODIFICATION_BLOCKED'").fetchone()[0] == 1


def test_repository_refuses_updates():
    with pytest.raises(NotImplementedError):
        LogRepository().update(1, {"description": "tampered"})


def test_deleting_a_log_is_itself_logged(api, db, add_logs):
    add_logs([(4, "LOGIN_FAILED", "Warning", "Users and Identity Management", "2026-12-01 08:00:00")])
    assert api("delete", "/logs/1", "admin").status_code == 200
    assert db.execute("SELECT COUNT(*) FROM logs WHERE action_performed = 'LOG_DELETED'").fetchone()[0] == 1


# ---------------------------------------------------------------- search
def test_search_parameter_checks(api):
    assert api("get", "/logs/search", "auditor").status_code == 400
    assert api("get", "/logs/search?colour=red", "auditor").status_code == 400
    assert api("get", "/logs/search?date=2026-13-01", "auditor").status_code == 400
    assert api("get", "/logs/search?severity=Loud", "auditor").status_code == 400
    assert api("get", "/logs/search?action=", "auditor").status_code == 400


def test_search_by_date_includes_the_whole_day(api, add_logs):
    add_logs([(1, "A_START", "Information", "Asset Management", "2026-12-01 00:00:00"),
              (1, "A_END", "Information", "Asset Management", "2026-12-01 23:59:59"),
              (1, "NEXT_DAY", "Information", "Asset Management", "2026-12-02 00:00:00"),
              (1, "DAY_BEFORE", "Information", "Asset Management", "2026-11-30 23:59:59")])
    actions = {l["action_performed"] for l in api("get", "/logs/search?date=2026-12-01", "auditor")
               .get_json()["data"]["logs"]}
    assert actions == {"A_START", "A_END"}


def test_search_by_username_and_combined_filters(api, add_logs):
    add_logs([(2, "INCIDENT_UPDATED", "Warning", "Incident Management", "2026-12-01 10:00:00"),
              (2, "INCIDENT_UPDATED", "Information", "Incident Management", "2026-12-01 11:00:00"),
              (4, "INCIDENT_UPDATED", "Warning", "Incident Management", "2026-12-01 12:00:00")])
    r = api("get", "/logs/search?user=ANALYST_KARIM&severity=Warning", "admin")
    logs = r.get_json()["data"]["logs"]
    assert len(logs) == 1 and logs[0]["username"] == "analyst_karim"
    by_id = api("get", "/logs/search?user=4", "admin").get_json()["data"]["logs"]
    assert {l["user_id"] for l in by_id} == {4}


# ---------------------------------------------------------------- roles (401 / 403)
@pytest.mark.parametrize("method, url, role, expected", [
    ("post", "/logs", "auditor", 403),
    ("post", "/logs", "analyst", 403),
    ("get", "/logs", "analyst", 403),
    ("get", "/logs", "regular", 403),
    ("delete", "/logs/1", "auditor", 403),
    ("get", "/logs/user/1", "analyst", 403),
    ("get", "/logs", None, 401),
    ("get", "/logs", "auditor", 200),
    ("get", "/logs/search?severity=Warning", "analyst", 200),
])
def test_role_rules(api, add_logs, method, url, role, expected):
    add_logs([(1, "LOGIN_SUCCESS", "Information", "Users and Identity Management", "2026-12-01 08:00:00")])
    kwargs = {"json": LOG} if method == "post" else {}
    assert api(method, url, role, **kwargs).status_code == expected


# ---------------------------------------------------------------- missing records (404) and edge cases
@pytest.mark.parametrize("url, method", [("/logs/9999", "get"), ("/logs/9999", "delete"), ("/logs/user/9999", "get")])
def test_missing_records_are_404(api, url, method):
    assert api(method, url, "admin").status_code == 404


def test_user_without_activity_gets_empty_list(api):
    r = api("get", "/logs/user/3", "auditor")
    assert r.status_code == 200
    assert r.get_json()["data"]["count"] == 0
    assert "no recorded activity" in r.get_json()["message"]


def test_log_of_deleted_user_shows_no_username(api, db, add_logs):
    add_logs([(None, "SYSTEM_EVENT", "Information", "Security Audit Logging", "2026-12-01 08:00:00")])
    logs = api("get", "/logs", "auditor").get_json()["data"]["logs"]
    assert logs[0]["user_id"] is None and logs[0]["username"] is None


# ---------------------------------------------------------------- Sprint II optimization: no N+1 queries
def test_listing_logs_uses_a_constant_number_of_connections(api, add_logs, monkeypatch):
    """GET /logs must not open one extra connection per log record (Sprint I did: N+1 user lookups)."""
    import common
    import models
    calls = {"n": 0}
    real = database.connect_to_db

    def counting():
        calls["n"] += 1
        return real()
    for module in (database, models, common):
        monkeypatch.setattr(module, "connect_to_db", counting)

    def connections_for_listing():
        calls["n"] = 0
        r = api("get", "/logs", "auditor")
        assert r.status_code == 200
        return calls["n"], r.get_json()["data"]["count"]

    rows = [(1, "LOGIN_SUCCESS", "Information", "Users and Identity Management", "2026-12-01 08:00:00")]
    add_logs(rows * 10)
    small, n_small = connections_for_listing()
    add_logs(rows * 190)
    large, n_large = connections_for_listing()
    assert (n_small, n_large) == (10, 200)
    assert small == large  # the same few connections whether there are 10 or 200 records


# ---------------------------------------------------------------- 500 / 503
def test_fault_paths(api, monkeypatch):
    assert api("get", "/logs", "admin", headers={"X-Fault-Inject": "500"}).status_code == 500
    assert api("get", "/logs", "admin", headers={"X-Fault-Inject": "503"}).status_code == 503
    auth = api.auth("admin")
    monkeypatch.setattr(database, "DB_PATH", "/nonexistent-dir/x.db")
    assert api.client.get("/logs", headers=auth).status_code == 503


# ---------------------------------------------------------------- service app basics
def test_health_and_unknown_route(api):
    health = api.client.get("/")
    assert health.status_code == 200 and health.get_json()["developer"] == "Zeinab Harb"
    missing = api.client.get("/no-such-route")
    assert missing.status_code == 404 and missing.get_json()["developer"] == "Zeinab Harb"
