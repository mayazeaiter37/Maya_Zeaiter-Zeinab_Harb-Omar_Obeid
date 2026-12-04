# Pytest suite - Service 1: Users and Identity Management (+ MFA, rate limiting, secure configuration)
# Maya Zeaiter
# Run from services/users:  pytest -v      (or: make test)
import time

import pyotp
import pytest

import database
from common import ApiError
from config import Config, ConfigError
from rate_limit import SlidingWindowLimiter, parse_limit
from service_app import create_app
from testing_support import Api
from validators import check_email, check_password, check_username, require_fields

NEW_USER = {"full_name": "New Person", "username": "new_person", "email": "new@company.com",
            "password": "Strong@123", "department": "Ops", "role": "Regular User"}


@pytest.fixture
def api(db_path):
    return Api(create_app({"RATE_LIMIT_ENABLED": False, "MFA_ENFORCE_ADMIN": False}))


@pytest.fixture
def strict_api(db_path):
    """Production-like behaviour: MFA enforced for admins and small rate limits."""
    return Api(create_app({"RATE_LIMIT_ENABLED": True, "MFA_ENFORCE_ADMIN": True,
                           "LOGIN_RATE_LIMIT": "5/60", "MFA_RATE_LIMIT": "20/60", "REGISTER_RATE_LIMIT": "3/60"}))


def log_count(db, action):
    return db.execute("SELECT COUNT(*) FROM logs WHERE action_performed = ?", (action,)).fetchone()[0]


# ---------------------------------------------------------------- unit tests: validation rules
@pytest.mark.parametrize("password,ok", [("Strong@123", True), ("short1!", False), ("nouppercase1!", False),
                                         ("NOLOWER1!", False), ("NoDigits!!", False), ("NoSymbol123", False)])
def test_password_policy(password, ok):
    errors = {}
    check_password(errors, {"password": password})
    assert ("password" not in errors) == ok


@pytest.mark.parametrize("email,ok", [("a@b.com", True), ("bad", False), ("x@y", False), ("a b@c.com", False)])
def test_email_format(email, ok):
    errors = {}
    check_email(errors, {"email": email})
    assert ("email" not in errors) == ok


@pytest.mark.parametrize("username,ok", [("abc", True), ("ab", False), ("has space", False), ("a" * 31, False)])
def test_username_format(username, ok):
    errors = {}
    check_username(errors, {"username": username})
    assert ("username" not in errors) == ok


def test_require_fields_raises_with_every_missing_field():
    with pytest.raises(ApiError) as exc:
        require_fields({"username": "  "}, ["username", "password"])
    assert exc.value.status_code == 400
    assert set(exc.value.errors) == {"username", "password"}


# ---------------------------------------------------------------- registration
def test_register_success_hashes_password(api, db):
    r = api.call("post", "/users/register", json=NEW_USER)
    assert r.status_code == 201
    body = r.get_json()
    assert body["developer"] == "Maya Zeaiter" and "password_hash" not in body["data"]
    stored = db.execute("SELECT password_hash FROM users WHERE username='new_person'").fetchone()[0]
    assert stored != NEW_USER["password"] and stored.startswith(("pbkdf2:", "scrypt:"))


def test_register_duplicate_is_409(api):
    assert api.call("post", "/users/register", json=NEW_USER).status_code == 201
    assert api.call("post", "/users/register", json=NEW_USER).status_code == 409


@pytest.mark.parametrize("body,status", [({}, 400), ({**NEW_USER, "is_admin": True}, 400),
                                         ({**NEW_USER, "email": "bad"}, 400), ({**NEW_USER, "role": "Hacker"}, 400)])
def test_register_invalid_input_is_400(api, body, status):
    assert api.call("post", "/users/register", json=body).status_code == status


def test_register_malformed_json_is_400(api):
    r = api.client.post("/users/register", data="{not json", content_type="application/json")
    assert r.status_code == 400 and r.get_json()["status"] == "error"


def test_privileged_role_requires_admin(api):
    body = {**NEW_USER, "role": "Security Administrator"}
    assert api.call("post", "/users/register", json=body).status_code == 403
    assert api.call("post", "/users/register", "admin_maya", json=body).status_code == 201


# ---------------------------------------------------------------- login and tokens
def test_login_success_returns_token(api):
    r = api.client.post("/users/login", json={"username": "admin_maya", "password": "Admin@1234"})
    assert r.status_code == 200
    data = r.get_json()["data"]
    assert data["token_type"] == "Bearer" and data["mfa_verified"] is False


def test_login_wrong_password_is_401_and_logged(api, db):
    before = log_count(db, "LOGIN_FAILED")
    r = api.client.post("/users/login", json={"username": "admin_maya", "password": "wrong"})
    assert r.status_code == 401
    assert log_count(db, "LOGIN_FAILED") == before + 1


def test_login_suspended_is_403(api):
    assert api.client.post("/users/login", json={"username": "user_suspended",
                                                 "password": "User@1234"}).status_code == 403


def test_missing_token_is_401_with_challenge_header(api):
    r = api.client.get("/users")
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"].startswith("Bearer")


def test_tampered_and_expired_tokens_are_401(db_path):
    api = Api(create_app({"TOKEN_MAX_AGE_SECONDS": -1}))
    assert api.call("get", "/users", "admin_maya").status_code == 401  # expired immediately
    r = api.client.get("/users", headers={"Authorization": "Bearer abc.def.ghi"})
    assert r.status_code == 401 and r.get_json()["message"] == "Invalid authentication token"


# ---------------------------------------------------------------- role checks / retrieval / update / delete
@pytest.mark.parametrize("who,status", [("admin_maya", 200), ("auditor_sara", 200), ("analyst_karim", 403),
                                        ("user_rami", 403)])
def test_get_all_users_roles(api, who, status):
    assert api.call("get", "/users", who).status_code == status


def test_unauthorized_attempt_is_audited(api, db):
    before = log_count(db, "UNAUTHORIZED_ACCESS")
    api.call("get", "/users", "analyst_karim")
    assert log_count(db, "UNAUTHORIZED_ACCESS") == before + 1


def test_get_user_by_username(api):
    assert api.call("get", "/users/admin_maya", "auditor_sara").status_code == 200
    assert api.call("get", "/users/ghost", "admin_maya").status_code == 404
    assert api.call("get", "/users/admin_maya", "user_rami").status_code == 403  # not their own record


def test_update_user_rules(api):
    assert api.call("put", "/users/4", "user_rami", json={"department": "Accounting"}).status_code == 200
    assert api.call("put", "/users/2", "user_rami", json={"department": "X"}).status_code == 403
    assert api.call("put", "/users/4", "user_rami", json={"role": "Auditor"}).status_code == 400
    assert api.call("put", "/users/999", "admin_maya", json={"department": "X"}).status_code == 404
    assert api.call("put", "/users/4", "admin_maya", json={"email": "karim@company.com"}).status_code == 409


def test_delete_user_rules(api):
    assert api.call("delete", "/users/1", "admin_maya").status_code == 400  # own account
    assert api.call("delete", "/users/999", "admin_maya").status_code == 404
    assert api.call("delete", "/users/1", "admin_maya").get_json()["status"] == "error"
    assert api.call("delete", "/users/4", "admin_maya").status_code == 409  # still owns an asset
    new_id = api.call("post", "/users/register", json=NEW_USER).get_json()["data"]["user_id"]
    assert api.call("delete", f"/users/{new_id}", "admin_maya").status_code == 200


def test_method_not_allowed_is_405(api):
    assert api.client.patch("/users/login").status_code == 405


# ---------------------------------------------------------------- 500 / 503 error handling
def test_unexpected_error_is_500_without_internal_details(db_path):
    api = Api(create_app({"ENABLE_FAULT_INJECTION": True}))
    r = api.call("get", "/users", "admin_maya", headers={"X-Fault-Inject": "500"})
    body = r.get_json()
    assert r.status_code == 500 and body["message"].startswith("Internal server error")
    assert "error_id" in body and "secrets.env" not in r.get_data(as_text=True)


def test_database_unavailable_is_503(api, monkeypatch, tmp_path):
    token = api.token("admin_maya")
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "missing-dir" / "db.sqlite"))
    r = api.client.get("/users", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 503 and r.headers["Retry-After"] == "30"


# ---------------------------------------------------------------- Enhancement 1: MFA
def enroll(api, username):
    secret = api.call("post", "/users/mfa/setup", username).get_json()["data"]["secret"]
    r = api.call("post", "/users/mfa/verify", username, json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200
    return secret


def next_code(secret):
    """Code of the next 30 s window: accepted (clock-drift window) and never used before."""
    return pyotp.TOTP(secret).at(time.time() + 30)


def test_mfa_setup_returns_secret_and_uri(strict_api):
    r = strict_api.call("post", "/users/mfa/setup", "admin_maya")
    assert r.status_code == 201
    assert r.get_json()["data"]["otpauth_uri"].startswith("otpauth://totp/")


def test_mfa_wrong_enrollment_code_is_401(strict_api):
    strict_api.call("post", "/users/mfa/setup", "admin_maya")
    assert strict_api.call("post", "/users/mfa/verify", "admin_maya", json={"code": "000000"}).status_code == 401
    assert strict_api.call("post", "/users/mfa/verify", "admin_maya", json={"code": "12ab"}).status_code == 400


def test_mfa_login_flow_success_failure_and_replay(strict_api, db):
    secret = enroll(strict_api, "admin_maya")
    r = strict_api.client.post("/users/login", json={"username": "admin_maya", "password": "Admin@1234"})
    data = r.get_json()["data"]
    assert data["mfa_required"] is True and "token" not in data

    bad = strict_api.client.post("/users/login/mfa", json={"mfa_token": data["mfa_token"], "code": "000000"})
    assert bad.status_code == 401 and log_count(db, "MFA_FAILED") >= 1

    code = next_code(secret)
    ok = strict_api.client.post("/users/login/mfa", json={"mfa_token": data["mfa_token"], "code": code})
    assert ok.status_code == 200 and ok.get_json()["data"]["mfa_verified"] is True

    replay = strict_api.client.post("/users/login/mfa", json={"mfa_token": data["mfa_token"], "code": code})
    assert replay.status_code == 401  # a used code cannot be replayed


def test_mfa_invalid_login_token_is_401(strict_api):
    r = strict_api.client.post("/users/login/mfa", json={"mfa_token": "forged", "code": "123456"})
    assert r.status_code == 401


def test_mfa_enforced_for_sensitive_admin_operations(strict_api):
    new_id = strict_api.call("post", "/users/register", json=NEW_USER).get_json()["data"]["user_id"]
    r = strict_api.call("delete", f"/users/{new_id}", "admin_maya", mfa=False)
    assert r.status_code == 403 and r.get_json()["errors"] == {"mfa": "required"}
    assert strict_api.call("put", f"/users/{new_id}", "admin_maya", json={"role": "Auditor"}).status_code == 403
    assert strict_api.call("put", f"/users/{new_id}", "admin_maya", json={"department": "X"}).status_code == 200
    assert strict_api.call("delete", f"/users/{new_id}", "admin_maya", mfa=True).status_code == 200


def test_mfa_disable_needs_valid_code(strict_api):
    secret = enroll(strict_api, "user_rami")
    assert strict_api.call("post", "/users/mfa/disable", "user_rami", json={"code": "000000"}).status_code == 401
    r = strict_api.call("post", "/users/mfa/disable", "user_rami", json={"code": next_code(secret)})
    assert r.status_code == 200
    assert strict_api.call("get", "/users/mfa/status", "user_rami").get_json()["data"]["mfa_enabled"] is False


# ---------------------------------------------------------------- Enhancement 2: rate limiting
def test_login_rate_limit_blocks_sixth_attempt(strict_api, db):
    statuses = [strict_api.client.post("/users/login", json={"username": "admin_maya", "password": "x"}).status_code
                for _ in range(6)]
    assert statuses == [401] * 5 + [429]
    r = strict_api.client.post("/users/login", json={"username": "admin_maya", "password": "Admin@1234"})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0  # even the right password waits
    assert log_count(db, "RATE_LIMIT_EXCEEDED") >= 1


def test_rate_limit_headers_and_configurable_limit(db_path):
    api = Api(create_app({"RATE_LIMIT_ENABLED": True, "LOGIN_RATE_LIMIT": "2/60"}))
    first = api.client.post("/users/login", json={"username": "admin_maya", "password": "Admin@1234"})
    assert first.headers["X-RateLimit-Limit"] == "2;w=60" and first.headers["X-RateLimit-Remaining"] == "1"
    api.client.post("/users/login", json={"username": "admin_maya", "password": "Admin@1234"})
    assert api.client.post("/users/login", json={"username": "admin_maya",
                                                 "password": "Admin@1234"}).status_code == 429


def test_rate_limit_is_per_client_ip(strict_api):
    for _ in range(5):
        strict_api.client.post("/users/login", json={"username": "a", "password": "b"},
                               environ_base={"REMOTE_ADDR": "10.0.0.1"})
    other = strict_api.client.post("/users/login", json={"username": "admin_maya", "password": "Admin@1234"},
                                   environ_base={"REMOTE_ADDR": "10.0.0.2"})
    assert other.status_code == 200


def test_sliding_window_recovers_after_window():
    now = [0.0]
    limiter = SlidingWindowLimiter(clock=lambda: now[0])
    assert [limiter.hit("k", 2, 10)[0] for _ in range(3)] == [True, True, False]
    now[0] = 10.5
    assert limiter.hit("k", 2, 10)[0] is True


@pytest.mark.parametrize("text", ["5", "0/60", "a/b", "5/-1"])
def test_parse_limit_rejects_bad_config(text):
    with pytest.raises(ValueError):
        parse_limit(text)


# ---------------------------------------------------------------- Enhancement 3: secure configuration
@pytest.fixture(autouse=True)
def no_local_env_files(monkeypatch):
    """Config tests must not read the developer's own .env files."""
    import config
    monkeypatch.setattr(config, "load_dotenv", lambda *a, **k: False)


def test_production_requires_secret_key(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("SECRET_KEY_FILE", raising=False)
    with pytest.raises(ConfigError, match="must be set"):
        Config()


@pytest.mark.parametrize("key,message", [("short", "at least 32"), ("dev-secret-change-me", "at least 32")])
def test_production_rejects_weak_keys(monkeypatch, key, message):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", key)
    with pytest.raises(ConfigError, match=message):
        Config()


def test_secret_key_read_from_file(monkeypatch, tmp_path):
    secret_file = tmp_path / "secret_key"
    secret_file.write_text("f" * 48 + "\n")
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.setenv("SECRET_KEY_FILE", str(secret_file))
    cfg = Config()
    assert cfg.secret_key == "f" * 48 and "f" * 48 not in str(cfg.summary())


def test_fault_injection_refused_in_production(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "k" * 40)
    monkeypatch.setenv("ENABLE_FAULT_INJECTION", "true")
    with pytest.raises(ConfigError):
        Config()


def test_key_rotation_keeps_old_tokens_valid(db_path):
    old_api = Api(create_app({"SECRET_KEY": "old" * 12, "SIGNING_KEYS": ["old" * 12]}))
    old_token = old_api.token("admin_maya")
    rotated = create_app({"SECRET_KEY": "new" * 12, "SIGNING_KEYS": ["old" * 12, "new" * 12]})
    after_cleanup = create_app({"SECRET_KEY": "new" * 12, "SIGNING_KEYS": ["new" * 12]})
    headers = {"Authorization": f"Bearer {old_token}"}
    assert rotated.test_client().get("/users", headers=headers).status_code == 200
    assert after_cleanup.test_client().get("/users", headers=headers).status_code == 401
