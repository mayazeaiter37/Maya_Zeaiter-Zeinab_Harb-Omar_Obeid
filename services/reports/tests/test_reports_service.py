# Pytest suite for Service 6 - Security Reports (Sprint II)
# Zeinab Harb
import os
import time

import pytest

from report_cache import ReportCache, report_cache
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


@pytest.fixture
def cache():
    """A fresh, enabled report cache for every test (it is module-level in the service)."""
    report_cache.enabled, report_cache.ttl = True, 300
    report_cache.clear()
    report_cache.reset_stats()
    yield report_cache
    report_cache.clear()


@pytest.fixture
def api(db_path, cache):
    from reports_service import reports_bp
    from threats_service import threats_bp  # used to change data through the API in the cache tests
    return RoleApi([reports_bp, threats_bp])

REPORTS = ["summary", "incidents", "assets", "threats", "vulnerabilities", "activity"]
NEW_THREAT = {"threat_type": "Domain", "threat_value": "cache-test.example.com", "description": "test",
              "severity_level": "Low", "source": "pytest"}


# ---------------------------------------------------------------- roles (401 / 403) and success
@pytest.mark.parametrize("report", REPORTS)
@pytest.mark.parametrize("role, expected", [("admin", 200), ("auditor", 200), ("analyst", 403),
                                            ("regular", 403), (None, 401)])
def test_report_access(api, report, role, expected):
    r = api("get", f"/reports/{report}", role)
    assert r.status_code == expected
    assert r.get_json()["developer"] == "Zeinab Harb"


@pytest.mark.parametrize("query", ["?refresh=maybe", "?format=pdf", "?refresh=true&x=1"])
def test_bad_query_parameters_are_400(api, query):
    r = api("get", f"/reports/summary{query}", "admin")
    assert r.status_code == 400 and r.get_json()["errors"]


def test_refresh_rebuilds_a_cached_report(api):
    api("get", "/reports/assets", "admin")
    r = api("get", "/reports/assets?refresh=true", "admin")
    assert r.headers["X-Cache"] == "MISS" and r.get_json()["data"]["cache"]["reason"] == "refresh requested"
    assert api("get", "/reports/assets?refresh=false", "admin").headers["X-Cache"] == "HIT"


def test_unknown_report_is_404(api):
    assert api("get", "/reports/does-not-exist", "admin").status_code == 404


# ---------------------------------------------------------------- numbers match the database
def test_summary_counts_match_the_database(api, db):
    data = api("get", "/reports/summary", "admin").get_json()["data"]
    q = lambda sql: db.execute(sql).fetchone()[0]  # noqa: E731
    assert data["users"] == q("SELECT COUNT(*) FROM users")
    assert data["active_users"] == q("SELECT COUNT(*) FROM users WHERE account_status = 'Active'")
    assert data["critical_assets"] == q("SELECT COUNT(*) FROM assets WHERE criticality_level = 'Critical'")
    assert data["open_incidents"] == q("SELECT COUNT(*) FROM incidents WHERE status NOT IN ('Resolved','Closed')")
    assert data["open_vulnerabilities"] == q(
        "SELECT COUNT(*) FROM vulnerabilities WHERE status NOT IN ('Resolved','Closed')")
    assert data["critical_threats"] == q("SELECT COUNT(*) FROM threats WHERE severity_level = 'Critical'")


def test_group_results_list_every_value_even_zero(api):
    data = api("get", "/reports/threats", "auditor").get_json()["data"]
    assert set(data["threats_by_severity"]) == {"Low", "Medium", "High", "Critical"}
    assert sum(data["threats_by_type"].values()) == data["total_threats"]


def test_empty_tables_give_zeros_not_errors(api, db):
    db.execute("DELETE FROM vulnerabilities")
    db.commit()
    data = api("get", "/reports/vulnerabilities", "admin").get_json()["data"]
    assert data["total_vulnerabilities"] == 0 and data["average_cvss_score"] is None


def test_most_active_users_match_a_direct_count(api, db):
    data = api("get", "/reports/activity", "admin").get_json()["data"]
    expected = [tuple(r) for r in db.execute(
        "SELECT l.user_id, u.username, COUNT(*) FROM logs l LEFT JOIN users u ON u.user_id = l.user_id "
        "WHERE l.user_id IS NOT NULL GROUP BY l.user_id ORDER BY 3 DESC, 1 LIMIT 5")]
    assert [(u["user_id"], u["username"], u["activities"]) for u in data["most_active_users"]] == expected


# ---------------------------------------------------------------- caching enhancement
def test_second_request_is_a_cache_hit(api):
    first = api("get", "/reports/threats", "admin")
    second = api("get", "/reports/threats", "auditor")
    assert first.headers["X-Cache"] == "MISS" and second.headers["X-Cache"] == "HIT"
    a, b = first.get_json()["data"], second.get_json()["data"]
    assert a["threats_by_severity"] == b["threats_by_severity"]
    assert b["generated_by"] == "auditor_sara"  # the cached data is shared, the requester is not


def test_data_change_invalidates_only_dependent_reports(api, cache):
    api("get", "/reports/threats", "admin")
    api("get", "/reports/incidents", "admin")
    assert api("post", "/threats", "admin", json=NEW_THREAT).status_code == 201
    threats = api("get", "/reports/threats", "admin")
    assert threats.headers["X-Cache"] == "MISS"
    assert threats.get_json()["data"]["cache"]["reason"] == "data changed"
    assert threats.get_json()["data"]["total_threats"] == 9
    assert api("get", "/reports/incidents", "admin").headers["X-Cache"] == "HIT"  # incidents did not change
    assert cache.invalidations == 1


def test_direct_database_change_also_invalidates(api, db):
    api("get", "/reports/assets", "admin")
    db.execute("UPDATE assets SET criticality_level = 'Critical' WHERE asset_id = 6")  # e.g. another container
    db.commit()
    r = api("get", "/reports/assets", "admin")
    assert r.headers["X-Cache"] == "MISS" and r.get_json()["data"]["critical_assets"] == 3


def test_clear_cache_and_stats(api):
    for _ in range(3):
        api("get", "/reports/summary", "admin")
    stats = api("get", "/reports/cache", "auditor").get_json()["data"]
    assert (stats["hits"], stats["misses"]) == (2, 1)
    assert stats["time_saved_ms"] >= 0
    assert api("delete", "/reports/cache", "auditor").status_code == 403
    cleared = api("delete", "/reports/cache", "admin")
    assert cleared.status_code == 200 and cleared.get_json()["data"]["removed"] == 1
    assert api("get", "/reports/summary", "admin").headers["X-Cache"] == "MISS"


def test_entry_expires_after_ttl(db_path):
    cache = ReportCache(ttl_seconds=0.05, enabled=True)
    build = lambda: {"n": 1}  # noqa: E731
    assert cache.get_or_build("k", ["threats"], build)[1]["status"] == "MISS"
    assert cache.get_or_build("k", ["threats"], build)[1]["status"] == "HIT"
    time.sleep(0.06)
    info = cache.get_or_build("k", ["threats"], build)[1]
    assert info["status"] == "MISS" and info["reason"] == "expired"


def test_cache_can_be_disabled(db_path):
    cache = ReportCache(enabled=False)
    assert cache.get_or_build("k", ["threats"], lambda: {})[1]["status"] == "BYPASS"
    assert cache.stats()["hits"] == 0


def test_cache_builder_errors_are_not_cached(db_path):
    cache = ReportCache(enabled=True)

    def failing():
        raise ZeroDivisionError("report bug")
    with pytest.raises(ZeroDivisionError):
        cache.get_or_build("broken", ["logs"], failing)
    assert cache.stats()["cached_reports"] == {}


# ---------------------------------------------------------------- 500 / 503
def test_fault_paths(api, monkeypatch):
    r = api("get", "/reports/summary", "admin", headers={"X-Fault-Inject": "500"})
    assert r.status_code == 500 and "secrets.env" not in r.get_data(as_text=True)
    import database
    auth = api.auth("admin")
    monkeypatch.setattr(database, "DB_PATH", "/nonexistent-dir/x.db")
    assert api.client.get("/reports/summary", headers=auth).status_code == 503


@pytest.mark.skipif(os.environ.get("RUN_SLOW_TESTS") != "1",
                    reason="large-dataset timing check runs only with RUN_SLOW_TESTS=1 (see profiling/)")
def test_cached_report_is_faster_on_large_data(api, db):
    db.executemany("INSERT INTO logs (user_id, action_performed, description, severity_level, related_service) "
                   "VALUES (1, 'LOGIN_SUCCESS', 'x', 'Information', 'Users and Identity Management')",
                   [()] * 50000)
    db.commit()
    miss = api("get", "/reports/activity", "admin").get_json()["data"]["cache"]["build_time_ms"]
    hit = api("get", "/reports/activity", "admin")
    assert hit.headers["X-Cache"] == "HIT" and miss > 1


# ---------------------------------------------------------------- service app basics
def test_health_and_unknown_route(api):
    health = api.client.get("/")
    assert health.status_code == 200 and health.get_json()["developer"] == "Zeinab Harb"
    missing = api.client.get("/no-such-route")
    assert missing.status_code == 404 and missing.get_json()["developer"] == "Zeinab Harb"
