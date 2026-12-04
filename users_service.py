# Service 1: Users and Identity Management Service
# Maya Zeaiter
from flask import Blueprint, current_app, g, request
from itsdangerous import BadSignature, SignatureExpired
from werkzeug.security import check_password_hash, generate_password_hash

import mfa
from common import (ADMIN, ANALYST, AUDITOR, REGULAR, ROLES, ApiError, _load_user_from_token, _serializer,
                    check_mfa, deny, generate_token, get_json_body, require_mfa, require_roles, success, write_log)
from models import UserRepository
from rate_limit import by_ip, by_ip_and_username, rate_limit
from validators import (check_choice, check_email, check_password, check_string, check_username, clean_str,
                        raise_if_errors, reject_unknown_fields, require_fields)

SERVICE = "Users and Identity Management"
ACCOUNT_STATUSES = ["Active", "Inactive", "Suspended"]

users_bp = Blueprint("users", __name__)
users = UserRepository()


def _optional_current_user():
    """Registration is public, but an admin token unlocks registering privileged roles."""
    if "Authorization" not in request.headers:
        return None
    return _load_user_from_token()


# ---------------------------------------------------------------- 1. User Registration (Maya Zeaiter)
@users_bp.route("/users/register", methods=["POST"])
@rate_limit("REGISTER_RATE_LIMIT", by_ip, scope="register", service=SERVICE)  # Sprint II
def register_user():
    data = get_json_body()
    fields = ["full_name", "username", "email", "password", "department", "role"]
    reject_unknown_fields(data, fields + ["account_status"])
    require_fields(data, fields)

    errors = {}
    for f in ("full_name", "department"):
        check_string(errors, data, f, 100)
    check_username(errors, data)
    check_email(errors, data)
    check_password(errors, data)
    check_choice(errors, data, "role", ROLES)
    check_choice(errors, data, "account_status", ACCOUNT_STATUSES)
    raise_if_errors(errors)

    caller = _optional_current_user()
    is_admin = caller is not None and caller["role"] == ADMIN
    if not is_admin and (data["role"] != REGULAR or "account_status" in data):
        raise ApiError(f"Only a Security Administrator can register a '{data['role']}' account "
                       "or set the account status", 403)

    username = clean_str(data["username"])
    email = clean_str(data["email"]).lower()
    if users.is_taken("username", username):
        raise ApiError(f"Username '{username}' is already taken", 409)
    if users.is_taken("email", email):
        raise ApiError(f"Email '{email}' is already registered", 409)

    user = users.insert({
        "full_name": clean_str(data["full_name"]),
        "username": username,
        "email": email,
        "password_hash": generate_password_hash(data["password"]),
        "department": clean_str(data["department"]),
        "role": data["role"],
        "account_status": data.get("account_status", "Active"),
    })
    actor = caller["user_id"] if caller else user.user_id
    write_log(actor, "USER_CREATED", f"User '{user.username}' registered with role '{user.role}'",
              "Information", SERVICE)
    return success("User registered successfully", user.to_dict(), 201)


# ---------------------------------------------------------------- 2. User Login (Maya Zeaiter)
@users_bp.route("/users/login", methods=["POST"])
@rate_limit("LOGIN_RATE_LIMIT", by_ip_and_username, scope="login", service=SERVICE)  # Sprint II
def login():
    data = get_json_body()
    require_fields(data, ["username", "password"])
    identifier = clean_str(data["username"])
    if not isinstance(identifier, str) or not isinstance(data["password"], str):
        raise ApiError("Username and password must be strings", 400)

    user = users.get_by_username_or_email(identifier)
    if user is None or not check_password_hash(user.password_hash, data["password"]):
        write_log(user.user_id if user else None, "LOGIN_FAILED",
                  f"Failed login attempt for '{identifier}'", "Warning", SERVICE)
        raise ApiError("Invalid username/email or password", 401)

    if user.account_status != "Active":
        write_log(user.user_id, "LOGIN_FAILED",
                  f"Login blocked for '{user.username}': account is {user.account_status}", "Warning", SERVICE)
        raise ApiError(f"Account is {user.account_status}. Contact a Security Administrator", 403)

    # Sprint II: users with MFA enabled get a short-lived challenge instead of an access token
    if mfa.is_enabled(user.user_id):
        write_log(user.user_id, "LOGIN_MFA_PENDING", f"Password accepted for '{user.username}', waiting for "
                  "the authenticator code", "Information", SERVICE)
        return success("Password accepted. Multi-factor authentication required: send the 6-digit "
                       "authenticator code to POST /users/login/mfa", {
                           "mfa_required": True,
                           "mfa_token": _serializer("mfa-login").dumps({"user_id": user.user_id}),
                           "expires_in_seconds": mfa.MFA_LOGIN_TOKEN_MAX_AGE,
                       })
    return _complete_login(user, mfa_verified=False)


def _complete_login(user, mfa_verified):
    users.touch_last_login(user.user_id)
    write_log(user.user_id, "LOGIN_SUCCESS", f"User '{user.username}' logged in"
              + (" with MFA" if mfa_verified else ""), "Information", SERVICE)
    user = users.get_by_id(user.user_id)
    return success("Authentication successful", {
        "token": generate_token(user.to_dict(), mfa=mfa_verified),
        "token_type": "Bearer",
        "expires_in_seconds": current_app.config.get("TOKEN_MAX_AGE_SECONDS", 8 * 60 * 60),
        "mfa_verified": mfa_verified,
        "user": user.to_dict(),
    })


# ---------------------------------------------------------------- 3. Update User Information (Maya Zeaiter)
@users_bp.route("/users/<int:user_id>", methods=["PUT"])
@require_roles(ADMIN, REGULAR, service=SERVICE)
def update_user(user_id):
    caller = g.current_user
    if caller["role"] == REGULAR and caller["user_id"] != user_id:
        deny("Regular users can only update their own information", SERVICE)

    data = get_json_body()
    allowed = ["full_name", "email", "department"]
    if caller["role"] == ADMIN:
        allowed += ["role", "account_status"]
    reject_unknown_fields(data, allowed)

    errors = {}
    for f in ("full_name", "department"):
        check_string(errors, data, f, 100)
    check_email(errors, data)
    check_choice(errors, data, "role", ROLES)
    check_choice(errors, data, "account_status", ACCOUNT_STATUSES)
    raise_if_errors(errors)
    if "role" in data or "account_status" in data:
        check_mfa(SERVICE)  # Sprint II: privilege changes need an MFA-verified admin session

    before = users.get_by_id(user_id)
    if before is None:
        raise ApiError(f"User with id {user_id} not found", 404)

    values = {k: clean_str(v) for k, v in data.items()}
    if "email" in values:
        values["email"] = values["email"].lower()
        if users.is_taken("email", values["email"], exclude_id=user_id):
            raise ApiError(f"Email '{values['email']}' is already registered", 409)

    after = users.update(user_id, values)
    write_log(caller["user_id"], "USER_UPDATED",
              f"User '{after.username}' updated fields: {', '.join(values)}", "Information", SERVICE)
    if "role" in values and values["role"] != before.role:
        write_log(caller["user_id"], "ROLE_CHANGED",
                  f"Role of '{after.username}' changed from '{before.role}' to '{after.role}'", "Warning", SERVICE)
    return success("User updated successfully", {"before": before.to_dict(), "after": after.to_dict()})


# ---------------------------------------------------------------- 4. Delete User (Maya Zeaiter)
@users_bp.route("/users/<int:user_id>", methods=["DELETE"])
@require_roles(ADMIN, service=SERVICE)
@require_mfa(SERVICE)  # Sprint II
def delete_user(user_id):
    caller = g.current_user
    if caller["user_id"] == user_id:
        raise ApiError("Administrators cannot delete their own account", 400)
    user = users.get_by_id(user_id)
    if user is None:
        raise ApiError(f"User with id {user_id} not found", 404)

    users.delete(user_id)  # FK violations (owned assets, reported incidents) -> 409 in app.py
    write_log(caller["user_id"], "USER_DELETED", f"User '{user.username}' (id {user_id}) deleted",
              "Warning", SERVICE)
    return success(f"User '{user.username}' deleted successfully", {"deleted_user_id": user_id})


# ---------------------------------------------------------------- 5. Retrieve All Users (Maya Zeaiter)
@users_bp.route("/users", methods=["GET"])
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def get_all_users():
    all_users = [u.to_dict() for u in users.get_all()]
    return success(f"{len(all_users)} user(s) found", {"count": len(all_users), "users": all_users})


# ---------------------------------------------------------------- 6. Retrieve User By Username (Maya Zeaiter)
@users_bp.route("/users/<string:username>", methods=["GET"])
@require_roles(ADMIN, AUDITOR, REGULAR, service=SERVICE)
def get_user_by_username(username):
    caller = g.current_user
    if caller["role"] == REGULAR and caller["username"] != username:
        deny("Regular users can only view their own information", SERVICE)
    user = users.get_by_username(username)
    if user is None:
        raise ApiError(f"User '{username}' not found", 404)
    return success("User found", user.to_dict())


# ================================================================ Sprint II - Professional Enhancement 1: MFA
ALL_ROLES = (ADMIN, ANALYST, REGULAR, AUDITOR)


def _code_from(data):
    require_fields(data, ["code"])
    code = data["code"]
    if not isinstance(code, str) or not code.isdigit() or len(code) != 6:
        raise ApiError("Invalid input", 400, {"code": "Must be the 6-digit code shown by the authenticator app"})
    return code


# ---------------------------------------------------------------- MFA status (Maya Zeaiter)
@users_bp.route("/users/mfa/status", methods=["GET"])
@require_roles(*ALL_ROLES, service=SERVICE)
def mfa_status():
    enrollment = mfa.get_enrollment(g.current_user["user_id"])
    return success("MFA status", {
        "user_id": g.current_user["user_id"],
        "mfa_enabled": bool(enrollment and enrollment["enabled"]),
        "enrollment_pending": bool(enrollment and not enrollment["enabled"]),
        "enabled_date": enrollment["enabled_date"] if enrollment else None,
        "current_session_mfa_verified": bool(g.get("token_mfa")),
        "required_for_role": g.current_user["role"] == ADMIN and current_app.config.get("MFA_ENFORCE_ADMIN", True),
    })


# ---------------------------------------------------------------- MFA enrollment step 1 (Maya Zeaiter)
@users_bp.route("/users/mfa/setup", methods=["POST"])
@require_roles(*ALL_ROLES, service=SERVICE)
def mfa_setup():
    caller = g.current_user
    if mfa.is_enabled(caller["user_id"]):
        raise ApiError("MFA is already enabled for this account. Disable it first to enroll a new device", 409)
    secret = mfa.start_enrollment(caller["user_id"])
    write_log(caller["user_id"], "MFA_ENROLLMENT_STARTED", f"'{caller['username']}' started MFA enrollment",
              "Information", SERVICE)
    return success("MFA enrollment started. Add the secret to an authenticator app (or scan the otpauth URI "
                   "as a QR code), then confirm with POST /users/mfa/verify", {
                       "secret": secret,
                       "otpauth_uri": mfa.provisioning_uri(secret, caller["username"],
                                                           current_app.config.get("MFA_ISSUER", "SecurityIR")),
                       "digits": 6, "period_seconds": mfa.STEP_SECONDS,
                   }, 201)


# ---------------------------------------------------------------- MFA enrollment step 2 (Maya Zeaiter)
@users_bp.route("/users/mfa/verify", methods=["POST"])
@require_roles(*ALL_ROLES, service=SERVICE)
@rate_limit("MFA_RATE_LIMIT", by_ip, scope="mfa_verify", service=SERVICE)
def mfa_verify_enrollment():
    caller = g.current_user
    data = get_json_body()
    reject_unknown_fields(data, ["code"])
    code = _code_from(data)
    enrollment = mfa.get_enrollment(caller["user_id"])
    if enrollment is None:
        raise ApiError("No MFA enrollment in progress. Start with POST /users/mfa/setup", 404)
    if enrollment["enabled"]:
        raise ApiError("MFA is already enabled for this account", 409)
    if not mfa.verify_code(caller["user_id"], code):
        write_log(caller["user_id"], "MFA_FAILED", f"Wrong code while enrolling '{caller['username']}'",
                  "Warning", SERVICE)
        raise ApiError("Invalid or expired authentication code", 401)
    mfa.enable(caller["user_id"])
    write_log(caller["user_id"], "MFA_ENABLED", f"MFA enabled for '{caller['username']}'", "Information", SERVICE)
    return success("MFA enabled. From now on log in with your password and then your authenticator code",
                   {"user_id": caller["user_id"], "mfa_enabled": True})


# ---------------------------------------------------------------- Login step 2 (Maya Zeaiter)
@users_bp.route("/users/login/mfa", methods=["POST"])
@rate_limit("MFA_RATE_LIMIT", by_ip, scope="mfa_login", service=SERVICE)
def login_mfa():
    data = get_json_body()
    reject_unknown_fields(data, ["mfa_token", "code"])
    require_fields(data, ["mfa_token", "code"])
    code = _code_from(data)
    try:
        payload = _serializer("mfa-login").loads(str(data["mfa_token"]), max_age=mfa.MFA_LOGIN_TOKEN_MAX_AGE)
    except SignatureExpired:
        raise ApiError("MFA login session expired. Log in with your password again", 401)
    except BadSignature:
        raise ApiError("Invalid MFA login token", 401)

    user = users.get_by_id(payload["user_id"])
    if user is None or not mfa.is_enabled(user.user_id):
        raise ApiError("Invalid MFA login token", 401)
    if user.account_status != "Active":
        raise ApiError(f"Account is {user.account_status}. Contact a Security Administrator", 403)
    if not mfa.verify_code(user.user_id, code):
        write_log(user.user_id, "MFA_FAILED", f"Wrong or reused authenticator code for '{user.username}'",
                  "Warning", SERVICE)
        raise ApiError("Invalid or expired authentication code", 401)
    return _complete_login(user, mfa_verified=True)


# ---------------------------------------------------------------- MFA disable (Maya Zeaiter)
@users_bp.route("/users/mfa/disable", methods=["POST"])
@require_roles(*ALL_ROLES, service=SERVICE)
@rate_limit("MFA_RATE_LIMIT", by_ip, scope="mfa_disable", service=SERVICE)
def mfa_disable():
    caller = g.current_user
    data = get_json_body()
    reject_unknown_fields(data, ["code"])
    code = _code_from(data)
    if not mfa.is_enabled(caller["user_id"]):
        raise ApiError("MFA is not enabled for this account", 409)
    if not mfa.verify_code(caller["user_id"], code):
        write_log(caller["user_id"], "MFA_FAILED", f"Wrong code while disabling MFA for '{caller['username']}'",
                  "Warning", SERVICE)
        raise ApiError("Invalid or expired authentication code", 401)
    mfa.disable(caller["user_id"])
    write_log(caller["user_id"], "MFA_DISABLED", f"MFA disabled for '{caller['username']}'", "Warning", SERVICE)
    return success("MFA disabled", {"user_id": caller["user_id"], "mfa_enabled": False})
