# Third-Party Notification Provider (Sprint II, Professional Enhancement 2)
# Omar Obeid
#
# Critical vulnerability alerts are also sent by email through an external provider (in Docker: the mock
# provider container, reached over the secnet network). Every attempt is recorded in notification_deliveries
# with its status (Sent / Failed / Skipped), number of attempts, the provider's message id or the error.
#
# Settings (environment, NAME_FILE secret file or .env, read through config.get_setting):
#   NOTIFY_PROVIDER                 http (default when a URL is set) | disabled
#   NOTIFY_PROVIDER_URL             e.g. http://notify-provider:5000/v1/messages
#   NOTIFY_PROVIDER_API_KEY(_FILE)  bearer credential; never logged, only its fingerprint is shown
#   NOTIFY_PROVIDER_TIMEOUT_SECONDS 3     per attempt
#   NOTIFY_PROVIDER_MAX_ATTEMPTS    3     timeouts, connection errors and 5xx are retried; 4xx are not
#   NOTIFY_PROVIDER_BACKOFF_SECONDS 0.5   doubled after every failed attempt
#   NOTIFY_PROVIDER_SENDER          security-alerts@company.com
import json
import socket
import time
import urllib.error
import urllib.request

from flask import current_app, has_app_context

from common import write_log
from config import fingerprint, get_setting
from database import connect_to_db

SERVICE = "Notification and Alert Management"
PERMANENT_ERRORS = (400, 401, 403, 404, 422)  # retrying cannot help: bad request or bad credentials
DEFAULTS = {"NOTIFY_PROVIDER_TIMEOUT_SECONDS": "3", "NOTIFY_PROVIDER_MAX_ATTEMPTS": "3",
            "NOTIFY_PROVIDER_BACKOFF_SECONDS": "0.5", "NOTIFY_PROVIDER_SENDER": "security-alerts@company.com"}


class ProviderError(Exception):
    def __init__(self, message, retryable):
        super().__init__(message)
        self.retryable = retryable


def setting(name):
    """app.config (tests override it there) first, then the environment / secret file / .env."""
    if has_app_context() and current_app.config.get(name) not in (None, ""):
        return str(current_app.config[name])
    return get_setting(name, DEFAULTS.get(name))


def provider_settings():
    url = setting("NOTIFY_PROVIDER_URL")
    mode = (setting("NOTIFY_PROVIDER") or ("http" if url else "disabled")).lower()
    return {"mode": mode, "url": url, "api_key": setting("NOTIFY_PROVIDER_API_KEY"),
            "timeout": float(setting("NOTIFY_PROVIDER_TIMEOUT_SECONDS")),
            "max_attempts": max(1, int(setting("NOTIFY_PROVIDER_MAX_ATTEMPTS"))),
            "backoff": float(setting("NOTIFY_PROVIDER_BACKOFF_SECONDS")),
            "sender": setting("NOTIFY_PROVIDER_SENDER")}


def public_status():
    """Provider configuration without the credential (GET /notifications/provider)."""
    s = provider_settings()
    return {"mode": s["mode"], "url": s["url"], "api_key": fingerprint(s["api_key"]) if s["api_key"] else "not set",
            "timeout_seconds": s["timeout"], "max_attempts": s["max_attempts"], "sender": s["sender"]}


def mask_email(address):
    name, _, domain = address.partition("@")
    return f"{name[:1]}***@{domain}" if domain else "***"


# ---------------------------------------------------------------- transport
def http_post(url, payload, api_key, timeout):
    """POST JSON, return the decoded JSON reply. Raises ProviderError (retryable or not)."""
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Bearer {api_key}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise ProviderError(f"provider answered HTTP {e.code}", retryable=e.code not in PERMANENT_ERRORS)
    except (socket.timeout, TimeoutError):
        raise ProviderError(f"provider did not answer within {timeout:g}s (timeout)", retryable=True)
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise ProviderError(f"provider did not answer within {timeout:g}s (timeout)", retryable=True)
        raise ProviderError(f"provider unreachable ({reason})", retryable=True)
    except (ValueError, OSError) as e:
        raise ProviderError(f"invalid provider response ({type(e).__name__})", retryable=True)


# ---------------------------------------------------------------- delivery records
def _row(conn, delivery_id):
    row = conn.execute("SELECT * FROM notification_deliveries WHERE delivery_id = ?", (delivery_id,)).fetchone()
    return dict(row) if row else None


def get_delivery(delivery_id):
    conn = connect_to_db()
    try:
        return _row(conn, delivery_id)
    finally:
        conn.close()


def list_deliveries(status=None):
    conn = connect_to_db()
    try:
        sql, params = "SELECT * FROM notification_deliveries", ()
        if status:
            sql, params = sql + " WHERE status = ?", (status,)
        return [dict(r) for r in conn.execute(sql + " ORDER BY delivery_id DESC", params).fetchall()]
    finally:
        conn.close()


def _save(delivery_id, **values):
    conn = connect_to_db()
    try:
        assignments = ", ".join(f"{k} = ?" for k in values)
        conn.execute(f"UPDATE notification_deliveries SET {assignments}, updated_date = datetime('now') "
                     f"WHERE delivery_id = ?", tuple(values.values()) + (delivery_id,))
        conn.commit()
        return _row(conn, delivery_id)
    finally:
        conn.close()


def create_delivery(recipient, subject, body, notification_id=None, vulnerability_id=None, channel="email"):
    conn = connect_to_db()
    try:
        cur = conn.execute("INSERT INTO notification_deliveries (notification_id, vulnerability_id, channel, "
                           "recipient, subject, body, provider) VALUES (?, ?, ?, ?, ?, ?, ?)",
                           (notification_id, vulnerability_id, channel, recipient, subject, body,
                            provider_settings()["mode"]))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def deliver(delivery_id, user_id=None):
    """Send one recorded delivery, retrying transient failures. Returns the updated record (never raises
    for provider problems: the caller's own operation must not fail because email is down)."""
    s = provider_settings()
    record = get_delivery(delivery_id)
    if s["mode"] == "disabled" or not s["url"]:
        return _save(delivery_id, status="Skipped", provider="disabled",
                     last_error="External provider disabled (NOTIFY_PROVIDER_URL not set)")
    if not s["api_key"]:
        return _save(delivery_id, status="Failed", last_error="NOTIFY_PROVIDER_API_KEY is not configured")

    payload = {"channel": record["channel"], "from": s["sender"], "to": record["recipient"],
               "subject": record["subject"], "body": record["body"], "reference": f"delivery-{delivery_id}"}
    attempts, error, wait = record["attempts"], None, s["backoff"]
    for attempt in range(1, s["max_attempts"] + 1):
        attempts += 1
        try:
            reply = http_post(s["url"], payload, s["api_key"], s["timeout"])
            record = _save(delivery_id, status="Sent", attempts=attempts, last_error=None, provider=s["mode"],
                           provider_message_id=str(reply.get("message_id", "")) or None)
            write_log(user_id, "EXTERNAL_ALERT_SENT",
                      f"Delivery {delivery_id} sent to {mask_email(record['recipient'])} after {attempt} attempt(s), "
                      f"provider message id {record['provider_message_id']}", "Information", SERVICE)
            return record
        except ProviderError as e:
            error = str(e)
            current_app.logger.warning("Delivery %s attempt %s/%s failed: %s", delivery_id, attempt,
                                       s["max_attempts"], error)
            if not e.retryable:
                break
            if attempt < s["max_attempts"]:
                time.sleep(wait)
                wait *= 2
    record = _save(delivery_id, status="Failed", attempts=attempts, last_error=error)
    write_log(user_id, "EXTERNAL_ALERT_FAILED",
              f"Delivery {delivery_id} to {mask_email(record['recipient'])} failed after {attempts} attempt(s): {error}",
              "Error", SERVICE)
    return record


def alert_critical_vulnerability(vulnerability, asset, notification_id, user_id):
    """Email the asset owner about a Critical vulnerability. Returns the delivery record."""
    conn = connect_to_db()
    try:
        owner = conn.execute("SELECT email, username FROM users WHERE user_id = ?", (asset.owner_id,)).fetchone()
    finally:
        conn.close()
    if owner is None:
        return None
    subject = f"[CRITICAL] {vulnerability.cve_identifier} on {asset.asset_name}"
    body = (f"{vulnerability.cve_identifier} '{vulnerability.title}' (CVSS {vulnerability.cvss_score}) was recorded "
            f"on asset '{asset.asset_name}' ({asset.ip_address}). Vulnerability id {vulnerability.vulnerability_id}. "
            f"Please start remediation immediately.")
    delivery_id = create_delivery(owner["email"], subject, body, notification_id, vulnerability.vulnerability_id)
    return deliver(delivery_id, user_id)
