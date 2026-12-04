# Shared helpers: JSON responses, API errors, audit logging, token auth and role checks
# Maya Zeaiter
import sqlite3
import uuid
from functools import wraps

from flask import current_app, g, jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.exceptions import HTTPException

from database import connect_to_db

STUDENT_NAME = "Maya Zeaiter"
TOKEN_MAX_AGE_SECONDS = 60 * 60 * 8  # 8 hours

ADMIN = "Security Administrator"
ANALYST = "Security Analyst"
REGULAR = "Regular User"
AUDITOR = "Auditor"
ROLES = [ADMIN, ANALYST, REGULAR, AUDITOR]


# ---------------------------------------------------------------- responses / errors
class ApiError(Exception):
    """Raised anywhere in a request; turned into {"status": "error", ...} by app.py."""

    def __init__(self, message, status_code=400, errors=None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.errors = errors


def current_developer():
    """Name shown in the "developer" field. Each blueprint sets g.developer in a before_request hook
    (Zeinab Harb); routes that don't set it keep Maya's default."""
    return g.get("developer", STUDENT_NAME)


def set_developer(blueprint, name):
    """Make every response of this blueprint (success and error) show `name` as developer. (Zeinab Harb)"""

    @blueprint.before_request
    def _set_developer():
        g.developer = name


def success(message, data=None, status_code=200):
    body = {"status": "success", "message": message, "developer": current_developer()}
    if data is not None:
        body["data"] = data
    return jsonify(body), status_code


def error_body(message, errors=None):
    body = {"status": "error", "message": message, "developer": current_developer()}
    if errors:
        body["errors"] = errors
    return body


def get_json_body():
    """Reject empty / non-JSON bodies before any validation happens."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data:
        raise ApiError("Request body must be a non-empty JSON object", 400)
    return data


# ---------------------------------------------------------------- audit logging
def write_log(user_id, action, description, severity="Information", service="Users and Identity Management"):
    """Insert a record into the shared logs table (Security Audit Logging Service)."""
    conn = connect_to_db()
    try:
        conn.execute(
            "INSERT INTO logs (user_id, action_performed, description, severity_level, related_service) "
            "VALUES (?, ?, ?, ?, ?)",
            (user_id, action, description, severity, service),
        )
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------- tokens
def _serializer(salt="auth-token"):
    # Sprint II: a list of keys (old ones first) so tokens survive a SECRET_KEY rotation. (Maya Zeaiter)
    keys = current_app.config.get("SIGNING_KEYS") or current_app.config["SECRET_KEY"]
    return URLSafeTimedSerializer(keys, salt=salt)


def _token_max_age():
    return current_app.config.get("TOKEN_MAX_AGE_SECONDS", TOKEN_MAX_AGE_SECONDS)


def generate_token(user, mfa=False):
    """Access token. `mfa` records whether the second factor was verified at login (Sprint II)."""
    return _serializer().dumps({"user_id": user["user_id"], "role": user["role"], "mfa": bool(mfa)})


def _load_user_from_token():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise ApiError("Missing authentication token. Send 'Authorization: Bearer <token>'", 401)
    token = header[len("Bearer "):].strip()
    try:
        payload = _serializer().loads(token, max_age=_token_max_age())
    except SignatureExpired:
        raise ApiError("Authentication token has expired, please log in again", 401)
    except BadSignature:
        raise ApiError("Invalid authentication token", 401)

    conn = connect_to_db()
    try:
        row = conn.execute("SELECT * FROM users WHERE user_id = ?", (payload["user_id"],)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise ApiError("User attached to this token no longer exists", 401)
    if row["account_status"] != "Active":
        raise ApiError(f"Account is {row['account_status']}; access denied", 403)
    g.token_mfa = bool(payload.get("mfa", False))
    return dict(row)


def require_roles(*allowed_roles, service="Users and Identity Management"):
    """Authenticate the caller, then check their role. Violations are written to the audit log."""

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            g.current_user = _load_user_from_token()
            role = g.current_user["role"]
            if role not in allowed_roles:
                write_log(
                    g.current_user["user_id"],
                    "UNAUTHORIZED_ACCESS",
                    f"{role} '{g.current_user['username']}' tried {request.method} {request.path}",
                    "Warning",
                    service,
                )
                raise ApiError("User does not have permission to perform this operation", 403)
            return view(*args, **kwargs)

        return wrapper

    return decorator


def deny(message, service):
    """Record a permission violation for checks that depend on the record (e.g. 'own data only')."""
    user = g.current_user
    write_log(user["user_id"], "UNAUTHORIZED_ACCESS",
              f"{user['role']} '{user['username']}' tried {request.method} {request.path}: {message}",
              "Warning", service)
    raise ApiError(message, 403)


# ---------------------------------------------------------------- Sprint II: MFA enforcement (Maya Zeaiter)
def check_mfa(service="Users and Identity Management"):
    """Sensitive operations: a Security Administrator must have logged in with a verified second factor.
    Switched off with MFA_ENFORCE_ADMIN=false (the default only in the testing environment)."""
    user = g.current_user
    if current_app.config.get("MFA_ENFORCE_ADMIN", True) and user["role"] == ADMIN and not g.get("token_mfa"):
        write_log(user["user_id"], "MFA_REQUIRED",
                  f"'{user['username']}' tried {request.method} {request.path} without MFA", "Warning", service)
        raise ApiError("This operation requires multi-factor authentication. Enroll with POST /users/mfa/setup "
                       "and POST /users/mfa/verify, then log in again with your authenticator code", 403,
                       {"mfa": "required"})


def require_mfa(service="Users and Identity Management"):
    """Decorator form of check_mfa; place it below @require_roles(...)."""

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            check_mfa(service)
            return view(*args, **kwargs)

        return wrapper

    return decorator


# ---------------------------------------------------------------- Sprint II: HTTP status codes (Maya Zeaiter)
# 400 invalid input | 401 no/invalid token | 403 role not allowed | 404 missing record | 409 conflict
# 429 rate limit | 500 unexpected error (no internals leaked) | 503 database/dependency unavailable
UNAVAILABLE_MARKERS = ("unable to open database", "database is locked", "disk i/o error", "readonly database")


def _is_unavailable(error):
    return isinstance(error, sqlite3.OperationalError) and any(m in str(error).lower() for m in UNAVAILABLE_MARKERS)


def register_error_handlers(app):
    """Consistent JSON error bodies for every service: {"status": "error", "message", "developer", ...}."""

    @app.errorhandler(ApiError)
    def handle_api_error(e):
        response = jsonify(error_body(e.message, e.errors))
        if e.status_code == 401:
            response.headers["WWW-Authenticate"] = 'Bearer realm="security-ir"'
        if e.status_code == 503:
            response.headers["Retry-After"] = "30"
        return response, e.status_code

    @app.errorhandler(sqlite3.IntegrityError)
    def handle_integrity_error(e):
        return jsonify(error_body("Operation violates a database constraint "
                                  "(the record is still referenced by other records)")), 409

    @app.errorhandler(sqlite3.OperationalError)
    def handle_operational_error(e):
        if _is_unavailable(e):
            app.logger.error("Database unavailable: %s", e)
            response = jsonify(error_body("Service temporarily unavailable: the database cannot be reached. "
                                          "Please retry later"))
            response.headers["Retry-After"] = "30"
            return response, 503
        return handle_unexpected(e)

    @app.errorhandler(HTTPException)
    def handle_http_error(e):
        return jsonify(error_body(e.description)), e.code

    @app.errorhandler(Exception)
    def handle_unexpected(e):
        # Full details go to the server log only; the client gets a reference id it can quote to support.
        error_id = uuid.uuid4().hex[:12]
        app.logger.exception("Unhandled error %s on %s %s", error_id, request.method, request.path)
        body = error_body("Internal server error. The error has been logged")
        body["error_id"] = error_id
        return jsonify(body), 500

    @app.before_request
    def fault_injection():
        """Test/demo only (ENABLE_FAULT_INJECTION=true, refused in production):
        header X-Fault-Inject: 500 raises an unexpected exception, 503 simulates a lost database."""
        if not app.config.get("ENABLE_FAULT_INJECTION"):
            return
        fault = request.headers.get("X-Fault-Inject")
        if fault == "500":
            raise RuntimeError("Injected failure: simulated bug with secret detail /etc/app/secrets.env")
        if fault == "503":
            raise sqlite3.OperationalError("unable to open database file (injected)")
