# Pytest suite - Service 3: Incident Management
# Maya Zeaiter
# Run from services/incidents:  pytest -v      (or: make test)
import pytest

import database
from models import Incident
from service_app import create_app
from testing_support import Api

NEW_INCIDENT = {"title": "Malware alert", "description": "EDR flagged a trojan", "category": "Malware Infection",
                "severity": "High", "asset_id": 2}


@pytest.fixture
def api(db_path):
    return Api(create_app({"RATE_LIMIT_ENABLED": False}))


def flow_to(api, incident_id, *statuses):
    for status in statuses:
        r = api.call("put", f"/incidents/{incident_id}/status", "admin_maya", json={"status": status})
        assert r.status_code == 200, r.get_json()


# ---------------------------------------------------------------- unit tests: status business rule
@pytest.mark.parametrize("current,nxt", [("Open", "Under Investigation"), ("Under Investigation", "Mitigated"),
                                         ("Mitigated", "Resolved"), ("Resolved", "Closed"), ("Closed", None)])
def test_status_flow_next_status(current, nxt):
    incident = Incident(1, "t", "d", "Other", "Low", 1, 1, None, current, "2026-01-01", None)
    assert incident.next_status() == nxt


def test_status_flow_rejects_skipping_and_going_back():
    incident = Incident(1, "t", "d", "Other", "Low", 1, 1, None, "Open", "2026-01-01", None)
    assert not incident.can_transition_to("Resolved")
    assert not incident.can_transition_to("Open")


# ---------------------------------------------------------------- create
def test_regular_user_creates_incident_as_reporter(api):
    r = api.call("post", "/incidents", "user_rami", json=NEW_INCIDENT)
    assert r.status_code == 201
    data = r.get_json()["data"]
    assert data["reporter_username"] == "user_rami" and data["status"] == "Open"


@pytest.mark.parametrize("change,status", [({"category": "Alien Attack"}, 400), ({"severity": "Extreme"}, 400),
                                           ({"asset_id": 0}, 400), ({"title": ""}, 400),
                                           ({"asset_id": 999}, 404)])
def test_create_incident_invalid(api, change, status):
    assert api.call("post", "/incidents", "admin_maya", json={**NEW_INCIDENT, **change}).status_code == status


def test_regular_user_cannot_set_reporter(api):
    assert api.call("post", "/incidents", "user_rami", json={**NEW_INCIDENT, "reporter_id": 1}).status_code == 400


@pytest.mark.parametrize("who,status", [(None, 401), ("analyst_karim", 403), ("auditor_sara", 403)])
def test_create_incident_permissions(api, who, status):
    assert api.call("post", "/incidents", who, json=NEW_INCIDENT).status_code == status


def test_create_incident_rate_limited_per_user(db_path):
    api = Api(create_app({"RATE_LIMIT_ENABLED": True, "INCIDENT_CREATE_RATE_LIMIT": "2/60"}))
    statuses = [api.call("post", "/incidents", "user_rami", json=NEW_INCIDENT).status_code for _ in range(3)]
    assert statuses == [201, 201, 429]
    assert api.call("post", "/incidents", "admin_maya", json=NEW_INCIDENT).status_code == 201  # other user


# ---------------------------------------------------------------- retrieve / access rules
@pytest.mark.parametrize("who,status", [("admin_maya", 200), ("auditor_sara", 200), ("analyst_karim", 403),
                                        ("user_rami", 403)])
def test_get_all_incidents_roles(api, who, status):
    assert api.call("get", "/incidents", who).status_code == status


def test_get_all_incidents_include_usernames(api):
    incidents = api.call("get", "/incidents", "admin_maya").get_json()["data"]["incidents"]
    assert incidents[0]["reporter_username"] == "admin_maya"
    assert incidents[1]["reporter_username"] == "user_rami"


def test_regular_user_sees_only_own_reports(api):
    assert api.call("get", "/incidents/2", "user_rami").status_code == 200   # reported by rami
    assert api.call("get", "/incidents/1", "user_rami").status_code == 403   # reported by admin


def test_missing_incident_is_404(api):
    assert api.call("get", "/incidents/999", "admin_maya").status_code == 404


# ---------------------------------------------------------------- assignment
def test_assign_creates_notification(api, db):
    r = api.call("put", "/incidents/1/assign", "admin_maya", json={"analyst_id": 2})
    assert r.status_code == 200
    row = db.execute("SELECT notification_type FROM notifications WHERE user_id = 2 ORDER BY notification_id "
                     "DESC LIMIT 1").fetchone()
    assert row[0] == "Incident Assignment"


@pytest.mark.parametrize("analyst_id,status", [(4, 400), (999, 404), ("2", 400)])
def test_assign_invalid_analyst(api, analyst_id, status):
    assert api.call("put", "/incidents/1/assign", "admin_maya", json={"analyst_id": analyst_id}).status_code == status


def test_analyst_only_accesses_assigned_incidents(api):
    api.call("put", "/incidents/1/assign", "admin_maya", json={"analyst_id": 2})
    assert api.call("get", "/incidents/1", "analyst_karim").status_code == 200
    assert api.call("get", "/incidents/1", "analyst_lina").status_code == 403


# ---------------------------------------------------------------- status updates and notes
def test_investigation_needs_an_assigned_analyst(api):
    r = api.call("put", "/incidents/1/status", "admin_maya", json={"status": "Under Investigation"})
    assert r.status_code == 400 and "Assign" in r.get_json()["message"]


def test_full_lifecycle_and_invalid_jump(api):
    api.call("put", "/incidents/1/assign", "admin_maya", json={"analyst_id": 2})
    bad = api.call("put", "/incidents/1/status", "admin_maya", json={"status": "Resolved"})
    assert bad.status_code == 400 and "allowed_flow" in bad.get_json()["errors"]
    flow_to(api, 1, "Under Investigation", "Mitigated", "Resolved")
    resolved = api.call("get", "/incidents/1", "admin_maya").get_json()["data"]
    assert resolved["resolution_date"] is not None
    assert api.call("put", "/incidents/1/status", "analyst_karim", json={"status": "Closed"}).status_code == 403
    flow_to(api, 1, "Closed")
    assert api.call("put", "/incidents/1/assign", "admin_maya", json={"analyst_id": 3}).status_code == 409


def test_notes_rules(api):
    api.call("put", "/incidents/1/assign", "admin_maya", json={"analyst_id": 2})
    r = api.call("post", "/incidents/1/notes", "analyst_karim", json={"note_content": "Isolated the host"})
    assert r.status_code == 201 and len(r.get_json()["data"]["incident"]["notes"]) == 1
    assert api.call("post", "/incidents/1/notes", "analyst_karim", json={}).status_code == 400
    assert api.call("post", "/incidents/1/notes", "analyst_lina", json={"note_content": "x"}).status_code == 403
    flow_to(api, 1, "Under Investigation", "Mitigated", "Resolved", "Closed")
    assert api.call("post", "/incidents/1/notes", "admin_maya", json={"note_content": "late"}).status_code == 409


# ---------------------------------------------------------------- 500 / 503
def test_unexpected_error_is_500(db_path):
    api = Api(create_app({"ENABLE_FAULT_INJECTION": True}))
    r = api.call("get", "/incidents", "admin_maya", headers={"X-Fault-Inject": "500"})
    assert r.status_code == 500 and "Traceback" not in r.get_data(as_text=True)


def test_database_unavailable_is_503(api, monkeypatch, tmp_path):
    token = api.token("admin_maya")
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "gone" / "db.sqlite"))
    assert api.client.get("/incidents", headers={"Authorization": f"Bearer {token}"}).status_code == 503
