# Pytest suite - Service 8: Notification and Alert Management (+ third-party notification provider)
# Omar Obeid
# Run from services/notifications:  pytest -v      (or: make test)
import json
import os
import sys
import urllib.error

import pytest

import notification_provider
from notification_provider import ProviderError
from service_app import create_app
from testing_support import Api

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "mock_provider"))
import mock_provider  # noqa: E402

NEW_NOTIFICATION = {"user_id": 3, "title": "Shift handover", "message": "Review open incidents before 18:00",
                    "notification_type": "System Notification", "severity_level": "Low"}
PROVIDER = {"NOTIFY_PROVIDER_URL": "http://provider.test/v1/messages", "NOTIFY_PROVIDER_API_KEY": "test-key-123",
            "NOTIFY_PROVIDER_BACKOFF_SECONDS": "0", "NOTIFY_PROVIDER_MAX_ATTEMPTS": "3"}
LIVE_PROVIDER_URL = os.environ.get("NOTIFY_PROVIDER_IT_URL")  # e.g. http://127.0.0.1:5110/v1/messages


@pytest.fixture
def api(db_path):
    return Api(create_app({"RATE_LIMIT_ENABLED": False, "MFA_ENFORCE_ADMIN": False, **PROVIDER}))


@pytest.fixture
def delivery(api):
    """A recorded (not yet sent) external delivery."""
    with api.app.app_context():
        return notification_provider.create_delivery("karim@company.com", "[CRITICAL] test", "body")


@pytest.fixture
def provider(monkeypatch):
    """Scriptable fake provider: queue the outcomes ('ok' or a ProviderError) of the next attempts."""
    class Fake:
        outcomes, calls = [], []

        def __call__(self, url, payload, api_key, timeout):
            self.calls.append(payload)
            outcome = self.outcomes.pop(0) if self.outcomes else "ok"
            if isinstance(outcome, Exception):
                raise outcome
            return {"message_id": f"msg-{len(self.calls)}"}

    fake = Fake()
    fake.outcomes, fake.calls = [], []
    monkeypatch.setattr(notification_provider, "http_post", fake)
    return fake


def notification_ids(api, who, user_id):
    r = api.call("get", f"/notifications/user/{user_id}", who)
    return r.status_code, [n["notification_id"] for n in (r.get_json().get("data") or {}).get("notifications", [])]


# ---------------------------------------------------------------- users only see their own notifications
def test_user_sees_only_own_notifications(api, db):
    code, ids = notification_ids(api, "user_rami", 4)
    own = {r[0] for r in db.execute("SELECT notification_id FROM notifications WHERE user_id = 4")}
    assert code == 200 and set(ids) == own and len(ids) == 2


@pytest.mark.parametrize("who,target", [("user_rami", 2), ("analyst_karim", 4), ("analyst_lina", 2)])
def test_viewing_someone_elses_inbox_is_403(api, db, who, target):
    r = api.call("get", f"/notifications/user/{target}", who)
    assert r.status_code == 403 and r.get_json()["developer"] == "Omar Obeid"
    assert db.execute("SELECT COUNT(*) FROM logs WHERE action_performed = 'UNAUTHORIZED_ACCESS'").fetchone()[0] == 1


@pytest.mark.parametrize("who", ["admin_maya", "auditor_sara"])
def test_admin_and_auditor_see_any_inbox(api, who):
    assert notification_ids(api, who, 2)[0] == 200


def test_empty_inbox_and_missing_user(api):
    r = api.call("get", "/notifications/user/3", "analyst_lina")
    assert r.status_code == 200 and r.get_json()["data"]["count"] == 0
    assert api.call("get", "/notifications/user/999", "admin_maya").status_code == 404


def test_single_notification_owner_check(api):
    assert api.call("get", "/notifications/5", "user_rami").status_code == 200  # notification 5 is Rami's
    assert api.call("get", "/notifications/1", "user_rami").status_code == 403  # notification 1 is Karim's
    assert api.call("get", "/notifications/999", "user_rami").status_code == 404


def test_analyst_search_is_scoped_to_own_inbox(api):
    data = api.call("get", "/notifications/search?severity=Critical", "analyst_karim").get_json()["data"]
    assert data["count"] == 2 and {n["user_id"] for n in data["notifications"]} == {2}
    assert api.call("get", "/notifications/search?user=user_rami", "analyst_karim").status_code == 403


def test_admin_search_by_username_and_status(api):
    data = api.call("get", "/notifications/search?user=user_rami&status=Unread", "admin_maya").get_json()["data"]
    assert data["count"] == 2 and all(n["username"] == "user_rami" for n in data["notifications"])


@pytest.mark.parametrize("query", ["", "?colour=red", "?type=Email", "?status=Archived", "?user="])
def test_search_rejects_bad_parameters(api, query):
    assert api.call("get", f"/notifications/search{query}", "admin_maya").status_code == 400


# ---------------------------------------------------------------- marking as read
def test_mark_as_read_sets_status_and_date(api, db):
    r = api.call("put", "/notifications/5/read", "user_rami")
    data = r.get_json()["data"]
    assert r.status_code == 200 and data["status"] == "Read" and data["read_date"]
    assert db.execute("SELECT status FROM notifications WHERE notification_id = 5").fetchone()[0] == "Read"


def test_mark_as_read_twice_is_idempotent(api):
    first = api.call("put", "/notifications/5/read", "user_rami").get_json()["data"]["read_date"]
    r = api.call("put", "/notifications/5/read", "user_rami")
    assert r.status_code == 200 and "already read" in r.get_json()["message"]
    assert r.get_json()["data"]["read_date"] == first


def test_cannot_mark_someone_elses_notification(api):
    assert api.call("put", "/notifications/1/read", "user_rami").status_code == 403
    assert api.call("put", "/notifications/1/read", "auditor_sara").status_code == 403  # auditors are read-only
    assert api.call("put", "/notifications/999/read", "admin_maya").status_code == 404


def test_unread_count_drops_after_reading(api):
    before = api.call("get", "/notifications/user/4", "user_rami").get_json()["data"]["unread_count"]
    api.call("put", "/notifications/5/read", "user_rami")
    after = api.call("get", "/notifications/user/4", "user_rami").get_json()["data"]["unread_count"]
    assert after == before - 1


# ---------------------------------------------------------------- create / delete
def test_create_notification_admin_only(api):
    assert api.call("post", "/notifications", None, json=NEW_NOTIFICATION).status_code == 401
    assert api.call("post", "/notifications", "analyst_karim", json=NEW_NOTIFICATION).status_code == 403
    r = api.call("post", "/notifications", "admin_maya", json=NEW_NOTIFICATION)
    assert r.status_code == 201 and r.get_json()["data"]["status"] == "Unread"


@pytest.mark.parametrize("changes,code", [({"user_id": 999}, 404), ({"user_id": 6}, 400),
                                          ({"severity_level": "Urgent"}, 400), ({"user_id": "3"}, 400),
                                          ({"title": "   "}, 400), ({"title": "x" * 151}, 400)])
def test_create_notification_validation(api, changes, code):
    assert api.call("post", "/notifications", "admin_maya", json={**NEW_NOTIFICATION, **changes}).status_code == code


def test_delete_notification(api):
    assert api.call("delete", "/notifications/2", "analyst_karim").status_code == 403
    assert api.call("delete", "/notifications/2", "admin_maya").status_code == 200
    assert api.call("delete", "/notifications/2", "admin_maya").status_code == 404


# ---------------------------------------------------------------- Enhancement 2: delivery, retries, failures
def test_delivery_success_first_attempt(api, delivery, provider):
    with api.app.app_context():
        record = notification_provider.deliver(delivery)
    assert record["status"] == "Sent" and record["attempts"] == 1 and record["provider_message_id"] == "msg-1"


def test_transient_failures_are_retried(api, delivery, provider, db):
    provider.outcomes = [ProviderError("provider answered HTTP 503", True),
                         ProviderError("provider did not answer within 3s (timeout)", True)]
    with api.app.app_context():
        record = notification_provider.deliver(delivery)
    assert record["status"] == "Sent" and record["attempts"] == 3 and len(provider.calls) == 3


def test_gives_up_after_max_attempts(api, delivery, provider, db):
    provider.outcomes = [ProviderError("provider unreachable (Connection refused)", True)] * 5
    with api.app.app_context():
        record = notification_provider.deliver(delivery)
    assert record["status"] == "Failed" and record["attempts"] == 3 and "unreachable" in record["last_error"]
    log = db.execute("SELECT description FROM logs WHERE action_performed = 'EXTERNAL_ALERT_FAILED'").fetchone()[0]
    assert "k***@company.com" in log and "karim@company.com" not in log  # recipient masked in the audit log


def test_bad_credentials_are_not_retried(api, delivery, provider):
    provider.outcomes = [ProviderError("provider answered HTTP 401", False)]
    with api.app.app_context():
        record = notification_provider.deliver(delivery)
    assert record["status"] == "Failed" and record["attempts"] == 1


def test_missing_api_key_fails_without_calling_provider(db_path, provider):
    api = Api(create_app({**PROVIDER, "NOTIFY_PROVIDER_API_KEY": ""}))
    with api.app.app_context():
        delivery_id = notification_provider.create_delivery("a@b.com", "s", "b")
        record = notification_provider.deliver(delivery_id)
    assert record["status"] == "Failed" and "not configured" in record["last_error"] and provider.calls == []


def test_http_errors_are_classified(monkeypatch):
    def raise_http(code):
        def opener(*args, **kwargs):
            raise urllib.error.HTTPError("http://x", code, "error", {}, None)
        return opener

    monkeypatch.setattr(notification_provider.urllib.request, "urlopen", raise_http(503))
    with pytest.raises(ProviderError) as exc:
        notification_provider.http_post("http://x", {}, "k", 1)
    assert exc.value.retryable is True
    monkeypatch.setattr(notification_provider.urllib.request, "urlopen", raise_http(401))
    with pytest.raises(ProviderError) as exc:
        notification_provider.http_post("http://x", {}, "k", 1)
    assert exc.value.retryable is False


def test_timeout_is_retryable(monkeypatch):
    def slow(*args, **kwargs):
        raise TimeoutError("timed out")

    monkeypatch.setattr(notification_provider.urllib.request, "urlopen", slow)
    with pytest.raises(ProviderError, match="timeout") as exc:
        notification_provider.http_post("http://x", {}, "k", 2)
    assert exc.value.retryable is True


# ---------------------------------------------------------------- Enhancement 2: API endpoints
def test_provider_status_never_shows_the_key(api):
    r = api.call("get", "/notifications/provider", "admin_maya")
    body = r.get_data(as_text=True)
    assert r.status_code == 200 and "test-key-123" not in body and r.get_json()["data"]["api_key"].startswith("sha256:")
    assert api.call("get", "/notifications/provider", "auditor_sara").status_code == 403


def test_retry_failed_delivery(api, delivery, provider):
    provider.outcomes = [ProviderError("provider answered HTTP 503", True)] * 3
    r = api.call("post", f"/notifications/deliveries/{delivery}/retry", "admin_maya")
    assert r.status_code == 503 and r.get_json()["errors"]["delivery"]["status"] == "Failed"
    r = api.call("post", f"/notifications/deliveries/{delivery}/retry", "admin_maya")  # provider is back
    assert r.status_code == 200 and r.get_json()["data"]["status"] == "Sent" and r.get_json()["data"]["attempts"] == 4
    assert api.call("post", f"/notifications/deliveries/{delivery}/retry", "admin_maya").status_code == 409


def test_retry_rules(api, delivery):
    assert api.call("post", f"/notifications/deliveries/{delivery}/retry", "auditor_sara").status_code == 403
    assert api.call("post", "/notifications/deliveries/999/retry", "admin_maya").status_code == 404


def test_list_and_filter_deliveries(api, delivery, provider):
    api.call("post", f"/notifications/deliveries/{delivery}/retry", "admin_maya")
    data = api.call("get", "/notifications/deliveries?status=Sent", "auditor_sara").get_json()["data"]
    assert data["count"] == 1 and data["by_status"]["Sent"] == 1
    assert api.call("get", "/notifications/deliveries?status=Lost", "admin_maya").status_code == 400
    assert api.call("get", "/notifications/deliveries", "user_rami").status_code == 403
    assert api.call("get", f"/notifications/deliveries/{delivery}", "admin_maya").status_code == 200
    assert api.call("get", "/notifications/deliveries/999", "admin_maya").status_code == 404


# ---------------------------------------------------------------- the mock provider itself
@pytest.fixture
def mock(monkeypatch):
    monkeypatch.setenv("MOCK_PROVIDER_API_KEY", "provider-secret")
    return mock_provider.create_app().test_client()


MESSAGE = {"channel": "email", "from": "a@company.com", "to": "b@company.com", "subject": "s", "body": "b",
           "reference": "delivery-1"}


def test_mock_provider_requires_the_key(mock):
    assert mock.post("/v1/messages", json=MESSAGE).status_code == 401
    assert mock.post("/v1/messages", json=MESSAGE, headers={"Authorization": "Bearer wrong"}).status_code == 401
    r = mock.post("/v1/messages", json=MESSAGE, headers={"Authorization": "Bearer provider-secret"})
    assert r.status_code == 202 and r.get_json()["message_id"].startswith("msg-")


def test_mock_provider_modes(mock):
    auth = {"Authorization": "Bearer provider-secret"}
    assert mock.post("/v1/mode", json={"mode": "down"}, headers=auth).status_code == 200
    assert mock.post("/v1/messages", json=MESSAGE, headers=auth).status_code == 503
    mock.post("/v1/mode", json={"mode": "flaky"}, headers=auth)
    assert mock.post("/v1/messages", json=MESSAGE, headers=auth).status_code == 503  # first attempt fails
    assert mock.post("/v1/messages", json=MESSAGE, headers=auth).status_code == 202  # the retry succeeds
    assert mock.post("/v1/mode", json={"mode": "broken"}, headers=auth).status_code == 400
    assert json.loads(mock.get("/v1/messages", headers=auth).data)["count"] == 1


@pytest.mark.skipif(not LIVE_PROVIDER_URL, reason="integration test: set NOTIFY_PROVIDER_IT_URL to a running "
                                                  "mock provider (docker compose up notify-provider)")
def test_live_provider_round_trip(db_path):
    key = os.environ.get("NOTIFY_PROVIDER_IT_KEY", "")
    api = Api(create_app({**PROVIDER, "NOTIFY_PROVIDER_URL": LIVE_PROVIDER_URL, "NOTIFY_PROVIDER_API_KEY": key}))
    with api.app.app_context():
        record = notification_provider.deliver(notification_provider.create_delivery("x@company.com", "s", "b"))
    assert record["status"] == "Sent" and record["provider_message_id"].startswith("msg-")
