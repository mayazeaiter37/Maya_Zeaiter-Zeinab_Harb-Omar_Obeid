# Pytest suite - Service 2: Asset Management
# Maya Zeaiter
# Run from services/assets:  pytest -v      (or: make test)
import pytest

import assets_service
import database
from common import ApiError
from service_app import create_app
from testing_support import Api
from validators import check_ip

NEW_ASSET = {"asset_name": "Mail Gateway", "asset_type": "Server", "ip_address": "10.0.5.25",
             "department": "IT Security", "owner_id": 1, "criticality_level": "High"}


@pytest.fixture
def api(db_path):
    return Api(create_app({"MFA_ENFORCE_ADMIN": False}))


# ---------------------------------------------------------------- unit tests: validation
@pytest.mark.parametrize("ip,ok", [("10.0.0.1", True), ("2001:db8::1", True), ("999.1.1.1", False),
                                   ("not-an-ip", False)])
def test_ip_validation(ip, ok):
    errors = {}
    check_ip(errors, {"ip_address": ip})
    assert ("ip_address" not in errors) == ok


def test_validate_asset_raises_for_bad_choices():
    with pytest.raises(ApiError) as exc:
        assets_service._validate_asset({"asset_type": "Toaster", "criticality_level": "Extreme"})
    assert exc.value.status_code == 400
    assert set(exc.value.errors) == {"asset_type", "criticality_level"}


def test_validate_asset_unknown_owner_is_404(db_path):
    with pytest.raises(ApiError) as exc:
        assets_service._validate_asset({"owner_id": 999})
    assert exc.value.status_code == 404


# ---------------------------------------------------------------- create
def test_create_asset_success_and_audit(api, db):
    r = api.call("post", "/assets", "admin_maya", json=NEW_ASSET)
    assert r.status_code == 201
    asset = r.get_json()["data"]
    assert asset["status"] == "Active" and asset["asset_name"] == "Mail Gateway"
    assert db.execute("SELECT COUNT(*) FROM logs WHERE action_performed='ASSET_CREATED'").fetchone()[0] == 1


@pytest.mark.parametrize("change", [{"ip_address": "300.1.1.1"}, {"asset_type": "Toaster"}, {"owner_id": "one"},
                                    {"asset_name": ""}, {"extra": 1}])
def test_create_asset_invalid_input_is_400(api, change):
    assert api.call("post", "/assets", "admin_maya", json={**NEW_ASSET, **change}).status_code == 400


def test_create_asset_missing_fields_lists_them(api):
    r = api.call("post", "/assets", "admin_maya", json={"asset_name": "X"})
    assert r.status_code == 400
    assert {"asset_type", "ip_address", "owner_id"} <= set(r.get_json()["errors"])


def test_create_asset_unknown_owner_is_404(api):
    assert api.call("post", "/assets", "admin_maya", json={**NEW_ASSET, "owner_id": 999}).status_code == 404


@pytest.mark.parametrize("who,status", [(None, 401), ("analyst_karim", 403), ("auditor_sara", 403),
                                        ("user_rami", 403)])
def test_create_asset_permissions(api, who, status):
    assert api.call("post", "/assets", who, json=NEW_ASSET).status_code == status


# ---------------------------------------------------------------- retrieve / search
@pytest.mark.parametrize("who,status", [("admin_maya", 200), ("auditor_sara", 200), ("analyst_karim", 403)])
def test_get_all_assets_roles(api, who, status):
    assert api.call("get", "/assets", who).status_code == status


def test_get_asset_includes_owner_and_related_incidents(api):
    data = api.call("get", "/assets/1", "analyst_karim").get_json()["data"]
    assert data["owner"]["username"] == "admin_maya"
    assert [i["incident_id"] for i in data["related_incidents"]] == [1]


def test_get_missing_asset_is_404(api):
    r = api.call("get", "/assets/999", "admin_maya")
    assert r.status_code == 404 and r.get_json()["message"] == "Asset with id 999 not found"


def test_search_assets(api):
    r = api.call("get", "/assets/search?criticality=Critical&department=it", "auditor_sara")
    assert r.status_code == 200
    assert {a["asset_id"] for a in r.get_json()["data"]["assets"]} == {1, 3}


@pytest.mark.parametrize("query", ["", "?color=red", "?criticality=Extreme"])
def test_search_assets_bad_parameters_are_400(api, query):
    assert api.call("get", f"/assets/search{query}", "admin_maya").status_code == 400


# ---------------------------------------------------------------- update / delete
def test_update_asset_returns_before_and_after(api):
    r = api.call("put", "/assets/2", "admin_maya", json={"status": "Under Maintenance"})
    assert r.status_code == 200
    data = r.get_json()["data"]
    assert data["before"]["status"] == "Active" and data["after"]["status"] == "Under Maintenance"


def test_update_missing_asset_is_404(api):
    assert api.call("put", "/assets/999", "admin_maya", json={"status": "Inactive"}).status_code == 404


def test_delete_asset_and_then_404(api):
    assert api.call("delete", "/assets/6", "admin_maya").status_code == 200
    assert api.call("get", "/assets/6", "admin_maya").status_code == 404
    assert api.call("delete", "/assets/6", "admin_maya").status_code == 404


def test_delete_asset_requires_mfa_when_enforced(db_path):
    api = Api(create_app({"MFA_ENFORCE_ADMIN": True}))
    assert api.call("delete", "/assets/6", "admin_maya", mfa=False).status_code == 403
    assert api.call("delete", "/assets/6", "admin_maya", mfa=True).status_code == 200


# ---------------------------------------------------------------- 500 / 503
def test_fault_injection_500_and_503(db_path):
    api = Api(create_app({"ENABLE_FAULT_INJECTION": True}))
    assert api.call("get", "/assets", "admin_maya", headers={"X-Fault-Inject": "500"}).status_code == 500
    assert api.call("get", "/assets", "admin_maya", headers={"X-Fault-Inject": "503"}).status_code == 503


def test_database_unavailable_is_503(api, monkeypatch, tmp_path):
    token = api.token("admin_maya")
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "gone" / "db.sqlite"))
    r = api.client.get("/assets/1", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 503 and r.get_json()["developer"] == "Maya Zeaiter"
