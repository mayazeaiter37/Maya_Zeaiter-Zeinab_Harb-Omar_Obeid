# Pytest suite - Service 7: Vulnerability Management (+ Critical alerts through the third-party provider)
# Omar Obeid
# Run from services/vulnerabilities:  pytest -v      (or: make test)
import pytest

import notification_provider
from common import ApiError
from models import Vulnerability
from service_app import create_app
from testing_support import Api
from validators import check_cve, check_cvss, raise_if_errors

NEW_VULN = {"title": "Apache path traversal", "description": "Path traversal and RCE in Apache HTTP Server 2.4.49",
            "cve_identifier": "CVE-2021-41773", "cvss_score": 7.5, "severity_level": "High",
            "affected_asset_id": 1, "discovery_source": "Nessus scan"}
CRITICAL_VULN = dict(NEW_VULN, cve_identifier="CVE-2024-3400", title="PAN-OS command injection",
                     cvss_score=10.0, severity_level="Critical")
PROVIDER = {"NOTIFY_PROVIDER_URL": "http://provider.test/v1/messages", "NOTIFY_PROVIDER_API_KEY": "test-key-123",
            "NOTIFY_PROVIDER_BACKOFF_SECONDS": "0", "NOTIFY_PROVIDER_MAX_ATTEMPTS": "3"}


@pytest.fixture
def api(db_path):
    return Api(create_app({"RATE_LIMIT_ENABLED": False, "MFA_ENFORCE_ADMIN": False}))


@pytest.fixture
def provider_api(db_path):
    return Api(create_app({"RATE_LIMIT_ENABLED": False, "MFA_ENFORCE_ADMIN": False, **PROVIDER}))


@pytest.fixture
def sent(monkeypatch):
    """Replace the HTTP call to the provider; records every request and answers 202 with a message id."""
    calls = []

    def fake_post(url, payload, api_key, timeout):
        calls.append({"url": url, "payload": payload, "api_key": api_key})
        return {"message_id": f"msg-{len(calls)}"}

    monkeypatch.setattr(notification_provider, "http_post", fake_post)
    return calls


def create(api, **changes):
    r = api.call("post", "/vulnerabilities", "admin_maya", json=dict(NEW_VULN, **changes))
    assert r.status_code == 201, r.get_json()
    return r.get_json()["data"]


def move(api, vulnerability_id, status, who="analyst_karim", **extra):
    return api.call("put", f"/vulnerabilities/{vulnerability_id}", who, json={"status": status, **extra})


# ---------------------------------------------------------------- unit tests: CVE format
@pytest.mark.parametrize("cve", ["CVE-2024-6387", "cve-2021-44228", "CVE-1999-0001", "CVE-2023-1234567"])
def test_valid_cve_formats(cve):
    errors = {}
    check_cve(errors, {"cve_identifier": cve})
    assert errors == {}


@pytest.mark.parametrize("cve", ["CVE-24-1234", "CVE-2024-123", "2024-6387", "CVE_2024_6387", "CVE-1998-0001",
                                 "CVE-2999-0001", "CVE-2024-12a4", ""])
def test_invalid_cve_formats_raise_400(cve):
    errors = {}
    check_cve(errors, {"cve_identifier": cve})
    with pytest.raises(ApiError) as exc:
        raise_if_errors(errors)
    assert exc.value.status_code == 400 and "cve_identifier" in exc.value.errors


def test_cve_must_be_a_string():
    errors = {}
    check_cve(errors, {"cve_identifier": 20246387})
    assert errors["cve_identifier"] == "Must be a string"


# ---------------------------------------------------------------- unit tests: CVSS range 0-10
@pytest.mark.parametrize("score", [0, 0.0, 0.1, 5, 9.9, 10, 10.0])
def test_cvss_boundaries_accepted(score):
    errors = {}
    check_cvss(errors, {"cvss_score": score})
    assert errors == {}


@pytest.mark.parametrize("score,message", [(-0.1, "between 0.0 and 10.0"), (10.1, "between 0.0 and 10.0"),
                                           (11, "between 0.0 and 10.0"), (7.55, "one decimal place"),
                                           ("7.5", "Must be a number"), (True, "Must be a number")])
def test_cvss_out_of_range_or_wrong_type(score, message):
    errors = {}
    check_cvss(errors, {"cvss_score": score})
    with pytest.raises(ApiError):
        raise_if_errors(errors)
    assert message in errors["cvss_score"]


@pytest.mark.parametrize("score,severity", [(0.0, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"),
                                            (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical")])
def test_severity_for_score_boundaries(score, severity):
    assert Vulnerability.severity_for_score(score) == severity


# ---------------------------------------------------------------- unit tests: status transitions
@pytest.mark.parametrize("current,target,allowed", [
    ("Open", "Under Investigation", True), ("Under Investigation", "In Progress", True),
    ("In Progress", "Resolved", True), ("Resolved", "Closed", True),
    ("Open", "Resolved", False), ("Open", "Closed", False), ("In Progress", "Open", False),
    ("Closed", "Open", False), ("Open", "Open", False)])
def test_transition_rules(current, target, allowed):
    v = Vulnerability(1, "t", "d", "CVE-2024-0001", 5.0, "Medium", 1, "scan", current, "2026-01-01 00:00:00", None)
    assert v.can_transition_to(target) is allowed


def test_closed_has_no_next_status():
    v = Vulnerability(1, "t", "d", "CVE-2024-0001", 5.0, "Medium", 1, "scan", "Closed", "2026-01-01 00:00:00", None)
    assert v.next_status() is None


# ---------------------------------------------------------------- create (API)
def test_create_success_shows_asset_and_developer(api, db):
    r = api.call("post", "/vulnerabilities", "admin_maya", json=NEW_VULN)
    body = r.get_json()
    assert r.status_code == 201 and body["developer"] == "Omar Obeid"
    assert body["data"]["status"] == "Open" and body["data"]["affected_asset"]["asset_name"] == "Main Web Server"
    assert db.execute("SELECT COUNT(*) FROM logs WHERE action_performed = 'VULNERABILITY_CREATED'").fetchone()[0] == 1


def test_create_normalizes_cve_to_upper_case(api):
    assert create(api, cve_identifier="cve-2021-41773")["cve_identifier"] == "CVE-2021-41773"


def test_create_invalid_cve_and_cvss_return_400(api):
    r = api.call("post", "/vulnerabilities", "admin_maya", json=dict(NEW_VULN, cve_identifier="CVE-21-1",
                                                                      cvss_score=10.5))
    assert r.status_code == 400
    assert {"cve_identifier", "cvss_score"} <= set(r.get_json()["errors"])


def test_create_severity_must_match_score(api):
    r = api.call("post", "/vulnerabilities", "admin_maya", json=dict(NEW_VULN, cvss_score=9.8))
    assert r.status_code == 400 and "expected 'Critical'" in r.get_json()["errors"]["severity_level"]


def test_create_missing_and_unknown_fields(api):
    assert api.call("post", "/vulnerabilities", "admin_maya", json={"title": "x"}).status_code == 400
    r = api.call("post", "/vulnerabilities", "admin_maya", json=dict(NEW_VULN, exploit="yes"))
    assert r.status_code == 400 and "exploit" in r.get_json()["errors"]


def test_create_duplicate_cve_on_same_asset_is_409(api):
    create(api)
    assert api.call("post", "/vulnerabilities", "admin_maya", json=NEW_VULN).status_code == 409
    assert create(api, affected_asset_id=3)["affected_asset_id"] == 3  # same CVE, other asset: allowed


def test_create_unknown_asset_is_404(api):
    assert api.call("post", "/vulnerabilities", "admin_maya", json=dict(NEW_VULN, affected_asset_id=999)).status_code == 404


@pytest.mark.parametrize("who,code", [(None, 401), ("analyst_karim", 403), ("auditor_sara", 403), ("user_rami", 403)])
def test_create_requires_admin(api, who, code):
    assert api.call("post", "/vulnerabilities", who, json=NEW_VULN).status_code == code


def test_high_vulnerability_notifies_asset_owner(api, db):
    create(api, affected_asset_id=2)  # asset 2 belongs to user_rami (id 4)
    row = db.execute("SELECT * FROM notifications WHERE user_id = 4 ORDER BY notification_id DESC").fetchone()
    assert row["notification_type"] == "Vulnerability Alert" and row["severity_level"] == "High"


# ---------------------------------------------------------------- read / search
@pytest.mark.parametrize("who,code", [("admin_maya", 200), ("analyst_karim", 200), ("auditor_sara", 200),
                                      ("user_rami", 403)])
def test_list_roles(api, who, code):
    assert api.call("get", "/vulnerabilities", who).status_code == code


def test_get_missing_vulnerability_is_404(api):
    r = api.call("get", "/vulnerabilities/9999", "admin_maya")
    assert r.status_code == 404 and r.get_json()["developer"] == "Omar Obeid"


def test_search_combined_filters(api):
    r = api.call("get", "/vulnerabilities/search?severity=Critical&status=Resolved", "analyst_karim")
    data = r.get_json()["data"]
    assert r.status_code == 200 and data["count"] == 1 and data["vulnerabilities"][0]["cve_identifier"] == "CVE-2023-20198"


def test_search_partial_cve_is_case_insensitive(api):
    data = api.call("get", "/vulnerabilities/search?cve=cve-2023", "admin_maya").get_json()["data"]
    assert data["count"] == 3


@pytest.mark.parametrize("query", ["", "?colour=red", "?severity=Severe", "?asset=abc", "?cve=%20"])
def test_search_rejects_bad_parameters(api, query):
    assert api.call("get", f"/vulnerabilities/search{query}", "admin_maya").status_code == 400


# ---------------------------------------------------------------- status transitions (API)
def test_full_status_flow_and_resolution_date(api):
    vid = create(api)["vulnerability_id"]
    for status in ["Under Investigation", "In Progress", "Resolved"]:
        assert move(api, vid, status).status_code == 200
    resolved = api.call("get", f"/vulnerabilities/{vid}", "admin_maya").get_json()["data"]
    assert resolved["status"] == "Resolved" and resolved["resolution_date"]
    assert move(api, vid, "Closed").status_code == 200
    r = move(api, vid, "Open")
    assert r.status_code == 400 and "already Closed" in r.get_json()["message"]


def test_skipping_a_status_is_rejected(api):
    vid = create(api)["vulnerability_id"]
    r = move(api, vid, "Resolved")
    assert r.status_code == 400 and "Next allowed status is 'Under Investigation'" in r.get_json()["message"]


def test_resolution_date_only_when_resolved(api):
    vid = create(api)["vulnerability_id"]
    r = move(api, vid, "Under Investigation", resolution_date="2026-11-01")
    assert r.status_code == 400 and "resolution_date" in r.get_json()["errors"]


@pytest.mark.parametrize("field", ["cve_identifier", "affected_asset_id", "title"])
def test_read_only_fields_cannot_change(api, field):
    r = api.call("put", "/vulnerabilities/1", "admin_maya", json={field: "x"})
    assert r.status_code == 400 and field in r.get_json()["errors"]


def test_update_missing_vulnerability_is_404(api):
    assert move(api, 9999, "Under Investigation").status_code == 404


def test_delete_requires_admin_then_404(api):
    assert api.call("delete", "/vulnerabilities/6", "analyst_karim").status_code == 403
    assert api.call("delete", "/vulnerabilities/6", "admin_maya").status_code == 200
    assert api.call("get", "/vulnerabilities/6", "admin_maya").status_code == 404


# ---------------------------------------------------------------- Enhancement 2: Critical alert through the provider
def test_critical_vulnerability_is_emailed_to_asset_owner(provider_api, sent, db):
    r = provider_api.call("post", "/vulnerabilities", "admin_maya", json=CRITICAL_VULN)
    alert = r.get_json()["data"]["external_alert"]
    assert r.status_code == 201 and alert["status"] == "Sent" and alert["attempts"] == 1
    assert alert["recipient"] == "m***@company.com"  # masked in the API response
    assert sent[0]["payload"]["to"] == "maya.admin@company.com" and sent[0]["api_key"] == "test-key-123"
    assert "[CRITICAL] CVE-2024-3400" in sent[0]["payload"]["subject"]
    row = db.execute("SELECT * FROM notification_deliveries").fetchone()
    assert row["status"] == "Sent" and row["provider_message_id"] == "msg-1" and row["notification_id"]


def test_high_vulnerability_is_not_emailed(provider_api, sent):
    data = create(provider_api)
    assert "external_alert" not in data and sent == []


def test_raising_severity_to_critical_sends_the_alert(provider_api, sent):
    vid = create(provider_api)["vulnerability_id"]
    r = provider_api.call("put", f"/vulnerabilities/{vid}", "admin_maya",
                          json={"cvss_score": 9.6, "severity_level": "Critical"})
    assert r.status_code == 200 and r.get_json()["data"]["external_alert"]["status"] == "Sent" and len(sent) == 1


def test_provider_outage_does_not_fail_the_vulnerability(provider_api, monkeypatch, db):
    def down(url, payload, api_key, timeout):
        raise notification_provider.ProviderError("provider answered HTTP 503", retryable=True)

    monkeypatch.setattr(notification_provider, "http_post", down)
    r = provider_api.call("post", "/vulnerabilities", "admin_maya", json=CRITICAL_VULN)
    alert = r.get_json()["data"]["external_alert"]
    assert r.status_code == 201 and alert["status"] == "Failed" and alert["attempts"] == 3
    assert db.execute("SELECT COUNT(*) FROM vulnerabilities WHERE cve_identifier = 'CVE-2024-3400'").fetchone()[0] == 1


def test_without_provider_url_the_alert_is_skipped(api, sent):
    r = api.call("post", "/vulnerabilities", "admin_maya", json=CRITICAL_VULN)
    assert r.get_json()["data"]["external_alert"]["status"] == "Skipped" and sent == []


# ---------------------------------------------------------------- 500 / 503 handling
def test_unexpected_error_is_500_without_details(db_path):
    api = Api(create_app({"ENABLE_FAULT_INJECTION": True}))
    r = api.call("get", "/vulnerabilities", "admin_maya", headers={"X-Fault-Inject": "500"})
    body = r.get_json()
    assert r.status_code == 500 and "error_id" in body and "secrets" not in r.get_data(as_text=True)


def test_database_unavailable_is_503(db_path):
    api = Api(create_app({"ENABLE_FAULT_INJECTION": True}))
    r = api.call("get", "/vulnerabilities", "admin_maya", headers={"X-Fault-Inject": "503"})
    assert r.status_code == 503 and r.headers["Retry-After"] == "30"
