# Pytest suite for Service 4 - Threat Intelligence (Sprint II)
# Zeinab Harb
# Covers validation, business rules, roles, missing records and edge cases, plus the external feed.
import os

import pytest
import requests

import threat_feed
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
from validators import normalize_threat_value


@pytest.fixture
def api(db_path):
    from threats_service import threats_bp
    return RoleApi([threats_bp])


@pytest.fixture
def mock_feed(monkeypatch):
    """Route the feed's HTTP calls to the mock feed app in-process (no network)."""
    import mock_feed as feed_app
    client = feed_app.app.test_client()
    monkeypatch.setenv("THREAT_FEEDS", "mock=http://mock-feed/feed,mock-slow=http://mock-feed/feed/slow,"
                                       "mock-broken=http://mock-feed/feed/broken,mock-invalid=http://mock-feed/feed/invalid")

    class FakeResponse:
        def __init__(self, r):
            self.status_code, self._r = r.status_code, r

        def json(self):
            data = self._r.get_json(silent=True)
            if data is None:
                raise ValueError("not JSON")
            return data

    def fake_get(url, timeout=None, headers=None):
        path = url.split("http://mock-feed", 1)[1]
        if path.endswith("/slow"):
            raise requests.Timeout("simulated slow feed")
        return FakeResponse(client.get(path))

    monkeypatch.setattr(threat_feed.requests, "get", fake_get)
    return feed_app

THREAT = {"threat_type": "IP Address", "threat_value": "192.0.2.77", "description": "Port scanner",
          "severity_level": "Medium", "source": "Firewall"}


# ---------------------------------------------------------------- validation (400)
@pytest.mark.parametrize("change, field", [
    ({"threat_type": "IP Address", "threat_value": "300.1.1.1"}, "threat_value"),
    ({"threat_type": "Domain", "threat_value": "not a domain"}, "threat_value"),
    ({"threat_type": "File Hash", "threat_value": "abc123"}, "threat_value"),
    ({"threat_type": "Ransomware"}, "threat_type"),
    ({"severity_level": "Extreme"}, "severity_level"),
    ({"description": ""}, "description"),
    ({"source": "x" * 101}, "source"),
])
def test_add_threat_rejects_invalid_fields(api, change, field):
    r = api("post", "/threats", "admin", json={**THREAT, **change})
    assert r.status_code == 400
    assert field in r.get_json()["errors"]


def test_add_threat_requires_all_fields_and_no_extra(api):
    missing = {k: v for k, v in THREAT.items() if k != "source"}
    assert api("post", "/threats", "admin", json=missing).status_code == 400
    assert api("post", "/threats", "admin", json={**THREAT, "threat_id": 5}).status_code == 400
    assert api("post", "/threats", "admin", data="not json", content_type="text/plain").status_code == 400


# ---------------------------------------------------------------- business rules
def test_add_threat_then_duplicate_is_rejected(api, db):
    r = api("post", "/threats", "admin", json=THREAT)
    assert r.status_code == 201
    assert r.get_json()["developer"] == "Zeinab Harb"
    assert api("post", "/threats", "admin", json={**THREAT, "threat_value": " 192.0.2.77 "}).status_code == 409
    assert db.execute("SELECT COUNT(*) FROM logs WHERE action_performed = 'THREAT_CREATED'").fetchone()[0] == 1


@pytest.mark.parametrize("threat_type, raw, expected", [
    ("IP Address", "2001:DB8::0001", "2001:db8::1"),
    ("Domain", "Login-Update.EXAMPLE.org.", "login-update.example.org"),
    ("File Hash", "D41D8CD98F00B204E9800998ECF8427E", "d41d8cd98f00b204e9800998ecf8427e"),
])
def test_values_are_normalized_so_duplicates_are_found(threat_type, raw, expected):
    assert normalize_threat_value(threat_type, raw) == (expected, None)


def test_update_cannot_change_the_indicator_itself(api):
    r = api("put", "/threats/1", "admin", json={"threat_value": "1.1.1.1"})
    assert r.status_code == 400
    assert "threat_value" in r.get_json()["errors"]
    assert api("put", "/threats/1", "admin", json={"severity_level": None}).status_code == 400
    ok = api("put", "/threats/1", "admin", json={"severity_level": "Critical"})
    assert ok.status_code == 200
    assert ok.get_json()["data"]["after"]["severity_level"] == "Critical"


def test_search_needs_valid_parameters(api):
    assert api("get", "/threats/search", "analyst").status_code == 400
    assert api("get", "/threats/search?colour=red", "analyst").status_code == 400
    assert api("get", "/threats/search?severity=Huge", "analyst").status_code == 400
    r = api("get", "/threats/search?severity=Critical", "analyst")
    assert r.status_code == 200
    assert {t["severity_level"] for t in r.get_json()["data"]["threats"]} == {"Critical"}


# ---------------------------------------------------------------- roles (401 / 403)
@pytest.mark.parametrize("method, url, role, expected", [
    ("post", "/threats", "analyst", 403),
    ("post", "/threats", "auditor", 403),
    ("get", "/threats", "regular", 403),
    ("delete", "/threats/1", "analyst", 403),
    ("get", "/threats", None, 401),
    ("get", "/threats", "auditor", 200),
    ("get", "/threats/1", "analyst", 200),
])
def test_role_rules(api, method, url, role, expected):
    kwargs = {"json": THREAT} if method == "post" else {}
    assert api(method, url, role, **kwargs).status_code == expected


def test_invalid_token_is_401(api):
    r = api.client.get("/threats", headers={"Authorization": "Bearer forged.token.value"})
    assert r.status_code == 401


# ---------------------------------------------------------------- missing records (404)
@pytest.mark.parametrize("method", ["get", "put", "delete"])
def test_unknown_threat_is_404(api, method):
    kwargs = {"json": {"description": "x"}} if method == "put" else {}
    r = api(method, "/threats/9999", "admin", **kwargs)
    assert r.status_code == 404
    assert r.get_json()["status"] == "error"


def test_delete_threat_removes_it_and_logs(api, db):
    assert api("delete", "/threats/8", "admin").status_code == 200
    assert api("get", "/threats/8", "admin").status_code == 404
    assert db.execute("SELECT COUNT(*) FROM logs WHERE action_performed = 'THREAT_DELETED'").fetchone()[0] == 1


# ---------------------------------------------------------------- 500 / 503 handling
def test_unexpected_error_hides_details(api):
    r = api("get", "/threats", "admin", headers={"X-Fault-Inject": "500"})
    assert r.status_code == 500
    body = r.get_data(as_text=True)
    assert "Traceback" not in body and "secrets.env" not in body
    assert r.get_json()["message"].startswith("Internal server error")


def test_database_down_is_503(api, monkeypatch):
    import database
    auth = api.auth("admin")
    monkeypatch.setattr(database, "DB_PATH", "/nonexistent-dir/security_system.db")
    r = api.client.get("/threats", headers=auth)
    assert r.status_code == 503 and r.headers["Retry-After"] == "30"
    assert r.get_json()["developer"] == "Zeinab Harb"


# ---------------------------------------------------------------- External threat-intelligence feed
@pytest.mark.parametrize("item, expected", [
    ({"type": "ipv4", "indicator": "198.51.100.9", "score": 39}, ("IP Address", "198.51.100.9", "Low")),
    ({"type": "IPv4", "indicator": "198.51.100.9", "score": 40}, ("IP Address", "198.51.100.9", "Medium")),
    ({"type": "domain", "indicator": "EVIL.example.com", "score": 89}, ("Domain", "evil.example.com", "High")),
    ({"type": "sha256", "indicator": "A" * 64, "score": 90}, ("File Hash", "a" * 64, "Critical")),
    ({"type": "malware", "indicator": "Trojan.X", "severity": "critical"}, ("Malware Signature", "Trojan.X", "Critical")),
])
def test_feed_items_are_normalized(item, expected):
    indicator, reason = threat_feed.normalize(item, "test-feed")
    assert reason is None
    assert (indicator["threat_type"], indicator["threat_value"], indicator["severity_level"]) == expected


@pytest.mark.parametrize("item, reason", [
    ({"type": "url", "indicator": "http://x", "score": 50}, "unknown indicator type"),
    ({"type": "ipv4", "indicator": "999.1.1.1", "score": 50}, "invalid IP Address"),
    ({"type": "ipv4", "indicator": "10.0.0.1"}, "missing severity"),
    ("just a string", "not an object"),
])
def test_bad_feed_items_are_rejected_with_a_reason(item, reason):
    indicator, why = threat_feed.normalize(item, "test-feed")
    assert indicator is None and reason in why


@pytest.mark.parametrize("failure, status, kind", [
    (requests.Timeout("slow"), 504, "timeout"),
    (requests.ConnectionError("down"), 502, "connection"),
])
def test_fetch_failures_raise_feed_error(monkeypatch, failure, status, kind):
    def boom(*args, **kwargs):
        raise failure
    monkeypatch.setattr(threat_feed.requests, "get", boom)
    with pytest.raises(threat_feed.FeedError) as excinfo:
        threat_feed.fetch("http://feed.invalid/x", timeout=0.5)
    assert excinfo.value.status_code == status and excinfo.value.kind == kind


def test_feed_sync_adds_enriches_and_rejects(api, db, mock_feed):
    r = api("post", "/threats/feed/sync", "admin", json={"feed": "mock"})
    assert r.status_code == 200, r.get_json()
    data = r.get_json()["data"]
    assert (data["received"], data["added"], data["enriched"], data["rejected"]) == (11, 5, 2, 4)
    # new indicators record where they came from
    sources = {row[0] for row in db.execute("SELECT source FROM threats WHERE threat_id > 8")}
    assert sources == {"Feed: mock"}
    # the feed rated a known IP Critical, so its severity was raised
    assert db.execute("SELECT severity_level FROM threats WHERE threat_value = '203.0.113.45'").fetchone()[0] == "Critical"
    enrichment = api("get", "/threats/1/enrichment", "analyst").get_json()["data"]["enrichments"]
    assert enrichment[0]["confidence"] == 90 and "botnet" in enrichment[0]["tags"]


def test_second_sync_only_enriches(api, mock_feed):
    api("post", "/threats/feed/sync", "admin", json={})
    data = api("post", "/threats/feed/sync", "admin", json={}).get_json()["data"]
    assert data["added"] == 0 and data["enriched"] == 7


@pytest.mark.parametrize("feed, status, failure", [
    ("mock-slow", 504, "timeout"),
    ("mock-broken", 502, "http_error"),
    ("mock-invalid", 502, "invalid_json"),
])
def test_feed_failures_are_reported_and_recorded(api, db, mock_feed, feed, status, failure):
    r = api("post", "/threats/feed/sync", "admin", json={"feed": feed})
    assert r.status_code == status
    assert r.get_json()["errors"]["failure"] == failure
    row = db.execute("SELECT status, error_message FROM threat_feed_imports ORDER BY import_id DESC").fetchone()
    assert row["status"] == "Failed" and row["error_message"]
    assert db.execute("SELECT COUNT(*) FROM logs WHERE action_performed = 'THREAT_FEED_FAILED'").fetchone()[0] == 1


def test_feed_sync_input_and_roles(api, mock_feed):
    assert api("post", "/threats/feed/sync", "admin", json={"feed": "http://evil.example/feed"}).status_code == 400
    assert api("post", "/threats/feed/sync", "admin", json={"timeout_seconds": 0}).status_code == 400
    assert api("post", "/threats/feed/sync", "analyst", json={}).status_code == 403
    assert api("get", "/threats/feed/imports", "regular").status_code == 403
    assert api("get", "/threats/9999/enrichment", "admin").status_code == 404


@pytest.mark.skipif(not os.environ.get("THREAT_FEED_LIVE_URL"),
                    reason="live feed check runs only when THREAT_FEED_LIVE_URL is set (docker compose mock-feed)")
def test_live_mock_feed_container_answers():
    items = threat_feed.fetch(os.environ["THREAT_FEED_LIVE_URL"], timeout=3)
    assert len(items) > 0


# ---------------------------------------------------------------- service app basics
def test_health_and_unknown_route(api):
    health = api.client.get("/")
    assert health.status_code == 200 and health.get_json()["developer"] == "Zeinab Harb"
    missing = api.client.get("/no-such-route")
    assert missing.status_code == 404 and missing.get_json()["developer"] == "Zeinab Harb"
