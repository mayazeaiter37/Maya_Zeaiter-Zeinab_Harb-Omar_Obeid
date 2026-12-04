# Multi-Factor Authentication helpers: TOTP (RFC 6238) enrollment and verification (Sprint II, Enhancement 1)
# Maya Zeaiter
import hmac
import time

import pyotp

from database import connect_to_db

STEP_SECONDS = 30
VALID_WINDOW = 1  # accept the previous/next 30 s code to tolerate clock drift
MFA_LOGIN_TOKEN_MAX_AGE = 300  # the half-logged-in state lasts 5 minutes


def get_enrollment(user_id):
    conn = connect_to_db()
    try:
        row = conn.execute("SELECT * FROM user_mfa WHERE user_id = ?", (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def is_enabled(user_id):
    enrollment = get_enrollment(user_id)
    return bool(enrollment and enrollment["enabled"])


def start_enrollment(user_id):
    """New random secret, stored as pending (enabled = 0) until the user proves they can generate codes."""
    secret = pyotp.random_base32()
    conn = connect_to_db()
    try:
        conn.execute("INSERT INTO user_mfa (user_id, totp_secret, enabled) VALUES (?, ?, 0) "
                     "ON CONFLICT(user_id) DO UPDATE SET totp_secret = excluded.totp_secret, enabled = 0, "
                     "enabled_date = NULL, last_used_step = NULL, created_date = datetime('now')",
                     (user_id, secret))
        conn.commit()
    finally:
        conn.close()
    return secret


def provisioning_uri(secret, username, issuer):
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def _matching_step(secret, code, now=None):
    """Time step whose code equals `code`, or None. Constant-time comparison."""
    if not isinstance(code, str) or not code.isdigit() or len(code) != 6:
        return None
    totp = pyotp.TOTP(secret)
    now = time.time() if now is None else now
    current = int(now // STEP_SECONDS)
    for step in range(current - VALID_WINDOW, current + VALID_WINDOW + 1):
        if hmac.compare_digest(totp.at(step * STEP_SECONDS), code):
            return step
    return None


def verify_code(user_id, code, now=None):
    """True when `code` is valid for this user and was not used before (replay protection)."""
    enrollment = get_enrollment(user_id)
    if enrollment is None:
        return False
    step = _matching_step(enrollment["totp_secret"], code, now)
    if step is None:
        return False
    if enrollment["last_used_step"] is not None and step <= enrollment["last_used_step"]:
        return False  # same (or older) code already used
    conn = connect_to_db()
    try:
        conn.execute("UPDATE user_mfa SET last_used_step = ? WHERE user_id = ?", (step, user_id))
        conn.commit()
    finally:
        conn.close()
    return True


def enable(user_id):
    conn = connect_to_db()
    try:
        conn.execute("UPDATE user_mfa SET enabled = 1, enabled_date = datetime('now') WHERE user_id = ?",
                     (user_id,))
        conn.commit()
    finally:
        conn.close()


def disable(user_id):
    conn = connect_to_db()
    try:
        conn.execute("DELETE FROM user_mfa WHERE user_id = ?", (user_id,))
        conn.commit()
    finally:
        conn.close()
