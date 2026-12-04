# Pytest suite - Service 9: Security Playbook and Response Automation
# (+ Incomplete Workflow Alerts and Security Response Recommendation)
# Omar Obeid
# Run from services/playbooks:  pytest -v      (or: make test)
import pytest

import recommendations
import workflow_alerts
from models import ResponseAction
from service_app import create_app
from testing_support import Api

NEW_PLAYBOOK = {"playbook_name": "DDoS Mitigation", "description": "Absorb and filter a volumetric attack",
                "incident_category": "Denial of Service", "severity_level": "High"}


@pytest.fixture
def api(db_path):
    return Api(create_app({"RATE_LIMIT_ENABLED": False, "MFA_ENFORCE_ADMIN": False}))


@pytest.fixture
def playbook(api):
    """A new playbook with steps 1-3, all Pending; step 1 assigned to analyst_karim (id 2)."""
    pid = api.call("post", "/playbooks", "admin_maya", json=NEW_PLAYBOOK).get_json()["data"]["playbook_id"]
    for step, text in enumerate(["Enable upstream scrubbing", "Rate-limit the edge", "Write the post-mortem"], 1):
        body = {"action_description": text, "step_number": step, **({"assigned_user_id": 2} if step == 1 else {})}
        assert api.call("post", f"/playbooks/{pid}/actions", "admin_maya", json=body).status_code == 201
    return api.call("get", f"/playbooks/{pid}", "admin_maya").get_json()["data"]


def set_status(api, action_id, status, who="analyst_karim", **extra):
    return api.call("put", f"/actions/{action_id}/status", who, json={"status": status, **extra})


def backdate(db, action_ids, minutes):
    db.executemany("UPDATE response_action_tracking SET pending_since = datetime('now', ?) WHERE action_id = ?",
                   [(f"-{minutes} minutes", a) for a in action_ids])
    db.commit()


def scan(api, minutes=60, who="admin_maya"):
    return api.call("post", "/playbooks/alerts/scan", who, json={"threshold_minutes": minutes})


# ---------------------------------------------------------------- unit tests: action status flow
@pytest.mark.parametrize("current,target,allowed", [
    ("Pending", "In Progress", True), ("In Progress", "Completed", True), ("Pending", "Completed", False),
    ("Completed", "Pending", False), ("In Progress", "Pending", False), ("Completed", "In Progress", False)])
def test_action_transition_rules(current, target, allowed):
    assert ResponseAction(1, 1, "x", 1, current, None, None).can_transition_to(target) is allowed


# ---------------------------------------------------------------- playbooks
def test_create_playbook_and_duplicate_name(api):
    r = api.call("post", "/playbooks", "admin_maya", json=NEW_PLAYBOOK)
    assert r.status_code == 201 and r.get_json()["developer"] == "Omar Obeid"
    dup = api.call("post", "/playbooks", "admin_maya", json={**NEW_PLAYBOOK, "playbook_name": "ddos mitigation"})
    assert dup.status_code == 409


@pytest.mark.parametrize("changes", [{"incident_category": "Alien Invasion"}, {"severity_level": "Severe"},
                                     {"playbook_name": ""}, {"owner": 1}])
def test_create_playbook_validation(api, changes):
    assert api.call("post", "/playbooks", "admin_maya", json={**NEW_PLAYBOOK, **changes}).status_code == 400


@pytest.mark.parametrize("who,code", [(None, 401), ("analyst_karim", 403), ("auditor_sara", 403)])
def test_create_playbook_admin_only(api, who, code):
    assert api.call("post", "/playbooks", who, json=NEW_PLAYBOOK).status_code == code


def test_get_playbook_with_ordered_steps_and_progress(api, playbook):
    assert [a["step_number"] for a in playbook["actions"]] == [1, 2, 3]
    assert playbook["progress"] == {"total_steps": 3, "completed_steps": 0, "percent_complete": 0}


def test_get_missing_playbook_and_role_rules(api):
    assert api.call("get", "/playbooks/999", "admin_maya").status_code == 404
    assert api.call("get", "/playbooks", "user_rami").status_code == 403
    assert api.call("get", "/playbooks", "auditor_sara").status_code == 200


def test_delete_playbook_cascades_actions(api, playbook, db):
    pid = playbook["playbook_id"]
    r = api.call("delete", f"/playbooks/{pid}", "admin_maya")
    assert r.status_code == 200 and r.get_json()["data"]["deleted_actions"] == 3
    assert db.execute("SELECT COUNT(*) FROM response_actions WHERE playbook_id = ?", (pid,)).fetchone()[0] == 0


# ---------------------------------------------------------------- step numbers are unique
def test_duplicate_step_number_is_409(api, playbook):
    r = api.call("post", f"/playbooks/{playbook['playbook_id']}/actions", "admin_maya",
                 json={"action_description": "Another step 2", "step_number": 2})
    assert r.status_code == 409 and r.get_json()["errors"]["existing_steps"] == "1, 2, 3"


def test_same_step_number_in_another_playbook_is_allowed(api, playbook):
    r = api.call("post", "/playbooks/3/actions", "admin_maya", json={"action_description": "Lock the account",
                                                                     "step_number": 1})
    assert r.status_code == 201


@pytest.mark.parametrize("step", [0, -1, "2", 1.5, True])
def test_step_number_must_be_positive_integer(api, playbook, step):
    r = api.call("post", f"/playbooks/{playbook['playbook_id']}/actions", "admin_maya",
                 json={"action_description": "x", "step_number": step})
    assert r.status_code == 400


def test_add_action_rules(api, playbook):
    pid = playbook["playbook_id"]
    assert api.call("post", "/playbooks/999/actions", "admin_maya",
                    json={"action_description": "x", "step_number": 9}).status_code == 404
    r = api.call("post", f"/playbooks/{pid}/actions", "admin_maya",
                 json={"action_description": "x", "step_number": 9, "assigned_user_id": 4})  # Regular User
    assert r.status_code == 400 and "Security Administrator or Security Analyst" in r.get_json()["message"]
    assert api.call("post", f"/playbooks/{pid}/actions", "auditor_sara",
                    json={"action_description": "x", "step_number": 9}).status_code == 403


def test_assignment_notifies_the_responder(api, playbook, db):
    row = db.execute("SELECT * FROM notifications WHERE user_id = 2 ORDER BY notification_id DESC").fetchone()
    assert row["title"] == "Response action assigned" and "Step 1" in row["message"]


# ---------------------------------------------------------------- Pending -> In Progress -> Completed
def test_full_action_flow_updates_progress(api, playbook):
    first = playbook["actions"][0]["action_id"]
    r = set_status(api, first, "In Progress")
    assert r.status_code == 200 and r.get_json()["data"]["after"]["status"] == "In Progress"
    r = set_status(api, first, "Completed")
    data = r.get_json()["data"]
    assert data["after"]["completion_date"] and data["playbook_progress"]["completed_steps"] == 1


def test_pending_cannot_jump_to_completed(api, playbook):
    r = set_status(api, playbook["actions"][0]["action_id"], "Completed")
    assert r.status_code == 400 and "Next allowed status is 'In Progress'" in r.get_json()["message"]


def test_completed_action_cannot_change(api, playbook):
    first = playbook["actions"][0]["action_id"]
    set_status(api, first, "In Progress")
    set_status(api, first, "Completed")
    r = set_status(api, first, "In Progress")
    assert r.status_code == 400 and "already Completed" in r.get_json()["message"]


def test_later_step_waits_for_earlier_steps(api, playbook):
    r = set_status(api, playbook["actions"][1]["action_id"], "In Progress", who="admin_maya")
    assert r.status_code == 409 and "step 1 (Pending)" in r.get_json()["message"]


def test_analyst_only_updates_own_actions(api, playbook):
    first = playbook["actions"][0]["action_id"]  # assigned to analyst_karim
    assert set_status(api, first, "In Progress", who="analyst_lina").status_code == 403


def test_unassigned_step_is_taken_by_whoever_starts_it(api, playbook):
    first, second = playbook["actions"][0]["action_id"], playbook["actions"][1]["action_id"]
    set_status(api, first, "In Progress")
    set_status(api, first, "Completed")
    r = set_status(api, second, "In Progress", who="analyst_lina")
    assert r.status_code == 200 and r.get_json()["data"]["after"]["assigned_user_id"] == 3


def test_completion_date_only_with_completed(api, playbook):
    r = set_status(api, playbook["actions"][0]["action_id"], "In Progress", completion_date="2026-11-01")
    assert r.status_code == 400 and "completion_date" in r.get_json()["errors"]


def test_update_missing_action_is_404(api):
    assert set_status(api, 999, "In Progress", who="admin_maya").status_code == 404


# ---------------------------------------------------------------- Enhancement 1: Incomplete Workflow Alerts
def test_new_actions_get_a_pending_since_timestamp(playbook, db):
    ids = [a["action_id"] for a in playbook["actions"]]
    rows = db.execute(f"SELECT COUNT(*) FROM response_action_tracking WHERE action_id IN ({','.join('?' * 3)})",
                      ids).fetchone()[0]
    assert rows == 3


def test_overdue_pending_action_alerts_the_assigned_user(api, playbook, db):
    first = playbook["actions"][0]["action_id"]
    backdate(db, [first], 120)
    r = scan(api, 60)
    report = r.get_json()["data"]
    alerted = [a for a in report["alerted"] if a["action_id"] == first][0]
    assert r.status_code == 200 and alerted["notified_username"] == "analyst_karim"
    assert alerted["notified_because"] == "assigned user"
    note = db.execute("SELECT * FROM notifications WHERE notification_id = ?", (alerted["notification_id"],)).fetchone()
    assert note["user_id"] == 2 and note["title"] == "Response action overdue" and note["severity_level"] == "High"


def test_unassigned_step_alerts_the_playbook_creator(api, playbook, db):
    second = playbook["actions"][1]["action_id"]
    backdate(db, [second], 120)
    alerted = [a for a in scan(api, 60).get_json()["data"]["alerted"] if a["action_id"] == second][0]
    assert alerted["notified_username"] == "admin_maya" and alerted["notified_because"].startswith("playbook creator")


def test_no_duplicate_alerts(api, playbook, db):
    first = playbook["actions"][0]["action_id"]
    backdate(db, [first], 120)
    assert len([a for a in scan(api, 60).get_json()["data"]["alerted"] if a["action_id"] == first]) == 1
    second_scan = scan(api, 60).get_json()["data"]
    assert first not in [a["action_id"] for a in second_scan["alerted"]]
    assert first in [a["action_id"] for a in second_scan["already_alerted"]]
    count = db.execute("SELECT COUNT(*) FROM notifications WHERE title = 'Response action overdue' AND message LIKE ?",
                       (f"Step 1 of playbook '{NEW_PLAYBOOK['playbook_name']}'%",)).fetchone()[0]
    assert count == 1


def test_claim_is_atomic_even_if_two_scans_race(api, playbook, db):
    first = playbook["actions"][0]["action_id"]
    backdate(db, [first], 120)
    row = [r for r in workflow_alerts.find_overdue(db, 60) if r["action_id"] == first][0]
    assert workflow_alerts._claim(db, row, 60) is True
    assert workflow_alerts._claim(db, row, 60) is False  # the UNIQUE(action_id) constraint wins


def test_actions_under_threshold_or_started_are_ignored(api, playbook, db):
    first, second = playbook["actions"][0]["action_id"], playbook["actions"][1]["action_id"]
    backdate(db, [first, second], 30)
    ids = [a["action_id"] for a in scan(api, 60).get_json()["data"]["alerted"]]
    assert first not in ids and second not in ids  # only 30 minutes old
    backdate(db, [first], 120)
    set_status(api, first, "In Progress")  # no longer Pending
    assert first not in [a["action_id"] for a in scan(api, 60).get_json()["data"]["alerted"]]


def test_inactive_responsible_user_is_skipped(api, playbook, db):
    first = playbook["actions"][0]["action_id"]
    db.execute("UPDATE users SET account_status = 'Suspended' WHERE user_id = 2")
    db.commit()
    backdate(db, [first], 120)
    skipped = [s for s in scan(api, 60).get_json()["data"]["skipped"] if s["action_id"] == first][0]
    assert "is Suspended" in skipped["reason"]


def test_default_threshold_comes_from_configuration(db_path, db):
    api = Api(create_app({"WORKFLOW_ALERT_THRESHOLD_MINUTES": 5}))
    r = api.call("post", "/playbooks/alerts/scan", "admin_maya")  # no body: configured threshold
    assert r.status_code == 200 and r.get_json()["data"]["threshold_minutes"] == 5


@pytest.mark.parametrize("body", [{"threshold_minutes": -1}, {"threshold_minutes": "60"},
                                  {"threshold_minutes": 10 ** 9}, {"minutes": 5}])
def test_scan_validation(api, body):
    assert api.call("post", "/playbooks/alerts/scan", "admin_maya", json=body).status_code == 400


def test_scan_and_list_roles(api, playbook, db):
    assert scan(api, who="analyst_karim").status_code == 403
    assert scan(api, who=None).status_code == 401
    backdate(db, [playbook["actions"][0]["action_id"]], 120)
    scan(api, 60)
    r = api.call("get", "/playbooks/alerts", "auditor_sara")
    assert r.status_code == 200 and r.get_json()["data"]["count"] >= 1
    assert api.call("get", "/playbooks/alerts", "analyst_karim").status_code == 403


def test_background_scanner_is_off_by_default(db_path):
    app = create_app()
    assert workflow_alerts.start_background_scanner(app) is None


# ---------------------------------------------------------------- Enhancement 3: Security Response Recommendation
def recommend(api, body, who="analyst_karim"):
    return api.call("post", "/playbooks/recommendations", who, json=body)


def test_recommendation_for_critical_vulnerability(api):
    r = recommend(api, {"vulnerability_id": 2})  # Log4Shell, CVSS 10.0 on HR Portal (High criticality)
    data = r.get_json()["data"]
    assert r.status_code == 200 and data["priority"]["level"] == "P1" and data["priority"]["score"] == 10.0
    assert data["input"]["category"] == "Malware Infection"
    assert data["recommended_playbook"]["playbook_name"] == "Ransomware Containment"
    assert data["rules_version"] == recommendations.RULES_VERSION


def test_recommendation_for_incident_uses_its_category(api):
    data = recommend(api, {"incident_id": 2}).get_json()["data"]  # Phishing, Medium, asset 2
    assert data["recommended_playbook"]["playbook_name"] == "Phishing Response"
    assert data["recommended_playbook"]["match_score"] == 50 + 30 + 5


def test_manual_input_without_asset(api):
    data = recommend(api, {"severity": "Medium", "incident_category": "Account Compromise"}).get_json()["data"]
    assert data["priority"]["score"] == 5.0 and data["priority"]["level"] == "P3"
    assert data["recommended_playbook"]["playbook_name"] == "Compromised Account Recovery"


def test_cvss_only_derives_the_severity(api):
    data = recommend(api, {"cvss_score": 3.1}).get_json()["data"]
    assert data["input"]["severity"] == "Low" and data["priority"]["level"] == "P4"


def test_no_matching_category_gives_a_note(api):
    data = recommend(api, {"severity": "Low", "incident_category": "Data Leakage"}).get_json()["data"]
    assert data["recommended_playbook"] is None and "consider creating one" in data["note"]


@pytest.mark.parametrize("criticality,status,expected", [("Low", "Active", 6.0), ("Critical", "Active", 9.8),
                                                         ("Critical", "Inactive", 8.3),
                                                         ("High", "Under Maintenance", 8.1)])
def test_priority_score_rules(criticality, status, expected):
    asset = {"criticality_level": criticality, "status": status, "other_open_high_vulnerabilities": 0,
             "open_incidents": 0}
    assert recommendations.priority("High", 7.5, asset)["score"] == expected


def test_exposure_bonus_and_clamp():
    asset = {"criticality_level": "Critical", "status": "Active", "other_open_high_vulnerabilities": 2,
             "open_incidents": 1}
    result = recommendations.priority("Critical", 9.0, asset)
    assert result["score"] == 10.0 and any("other open" in r for r in result["rationale"])


@pytest.mark.parametrize("text,category", [("Remote code execution in sshd", "Malware Infection"),
                                           ("weak RC4 cipher", "Data Leakage"),
                                           ("admin account creation via web UI", "Account Compromise"),
                                           ("A typo in the footer", "Other")])
def test_category_inference(text, category):
    assert recommendations.infer_category(text)[0] == category


@pytest.mark.parametrize("body,code", [({}, 400), ({"vulnerability_id": 1, "incident_id": 1}, 400),
                                       ({"vulnerability_id": 1, "severity": "High"}, 400),
                                       ({"severity": "Severe"}, 400), ({"cvss_score": 11}, 400),
                                       ({"cvss_score": 9.5, "severity": "Low"}, 400),
                                       ({"vulnerability_id": 999}, 404), ({"incident_id": 999}, 404),
                                       ({"severity": "High", "asset_id": 999}, 404)])
def test_recommendation_validation(api, body, code):
    assert recommend(api, body).status_code == code


@pytest.mark.parametrize("who,code", [(None, 401), ("auditor_sara", 403), ("user_rami", 403), ("admin_maya", 200)])
def test_recommendation_roles(api, who, code):
    assert recommend(api, {"severity": "High"}, who).status_code == code


def test_recommendation_is_audited(api, db):
    recommend(api, {"vulnerability_id": 1})
    assert db.execute("SELECT COUNT(*) FROM logs WHERE action_performed = 'RESPONSE_RECOMMENDED'").fetchone()[0] == 1
