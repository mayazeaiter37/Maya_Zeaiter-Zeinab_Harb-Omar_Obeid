# External Threat-Intelligence Feed integration (Sprint II enhancement, Service 4)
# Zeinab Harb
#
# Fetches indicators from an external feed, normalizes them to our threat model, adds the new ones,
# enriches the ones we already have (confidence, tags, first/last seen) and records where every value came
# from. Every sync attempt, successful or not, is stored in threat_feed_imports and written to the audit log.
#
# Configuration (environment variables):
#   THREAT_FEEDS          comma-separated allow-list of name=url pairs; the first one is the default.
#                         Only these URLs can ever be fetched (a client picks a feed by name, never by URL).
#   THREAT_FEED_TIMEOUT   seconds before a request is abandoned (default 3)
#   THREAT_FEED_API_KEY   optional key sent as the X-API-Key header (never stored in the code)
import os
import time

import requests

from database import connect_to_db
from validators import normalize_threat_value

SEVERITIES = ["Low", "Medium", "High", "Critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# feed vocabulary -> our threat_type
TYPE_MAP = {
    "ip": "IP Address", "ipv4": "IP Address", "ipv6": "IP Address", "ip address": "IP Address", "ip-address": "IP Address",
    "domain": "Domain", "hostname": "Domain", "fqdn": "Domain",
    "md5": "File Hash", "sha1": "File Hash", "sha256": "File Hash", "sha512": "File Hash", "hash": "File Hash",
    "file hash": "File Hash", "file_hash": "File Hash",
    "malware": "Malware Signature", "signature": "Malware Signature", "malware signature": "Malware Signature",
    "other": "Other",
}

DEFAULT_FEEDS = "mock=http://localhost:5199/feed"


class FeedError(Exception):
    """The feed could not be used. status_code is what the API returns (502 bad gateway, 504 timeout)."""

    def __init__(self, message, status_code=502, kind="error"):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.kind = kind


def configured_feeds():
    feeds = {}
    for part in os.environ.get("THREAT_FEEDS", DEFAULT_FEEDS).split(","):
        if "=" in part:
            name, url = part.split("=", 1)
            if name.strip() and url.strip():
                feeds[name.strip()] = url.strip()
    return feeds


def feed_timeout():
    try:
        return max(0.1, float(os.environ.get("THREAT_FEED_TIMEOUT", "3")))
    except ValueError:
        return 3.0


# ---------------------------------------------------------------- fetching
def fetch(url, timeout):
    """Download the feed and return its list of raw indicators. Raises FeedError on any failure."""
    headers = {"Accept": "application/json"}
    if os.environ.get("THREAT_FEED_API_KEY"):
        headers["X-API-Key"] = os.environ["THREAT_FEED_API_KEY"]
    try:
        response = requests.get(url, timeout=timeout, headers=headers)
    except requests.Timeout:
        raise FeedError(f"Threat feed did not answer within {timeout:g} seconds", 504, "timeout")
    except requests.ConnectionError:
        raise FeedError("Could not connect to the threat feed", 502, "connection")
    except requests.RequestException as e:
        raise FeedError(f"Threat feed request failed ({type(e).__name__})", 502, "request")
    if response.status_code != 200:
        raise FeedError(f"Threat feed returned HTTP {response.status_code}", 502, "http_error")
    try:
        payload = response.json()
    except ValueError:
        raise FeedError("Threat feed returned data that is not valid JSON", 502, "invalid_json")
    items = payload.get("indicators") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        raise FeedError("Threat feed JSON has no 'indicators' list", 502, "invalid_format")
    return items


# ---------------------------------------------------------------- normalizing
def severity_from(item):
    """Feed severity: an explicit level, or a 0-100 risk score mapped onto our four levels."""
    level = item.get("severity")
    if isinstance(level, str) and level.strip().capitalize() in SEVERITY_RANK:
        return level.strip().capitalize()
    score = item.get("score", item.get("risk_score"))
    if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 100:
        return "Low" if score < 40 else "Medium" if score < 70 else "High" if score < 90 else "Critical"
    return None


def normalize(item, feed_name):
    """Map one raw feed item onto our model. Returns (indicator, None) or (None, reason it was rejected)."""
    if not isinstance(item, dict):
        return None, "not an object"
    raw_type = str(item.get("type", "")).strip().lower()
    threat_type = TYPE_MAP.get(raw_type)
    if threat_type is None:
        return None, f"unknown indicator type '{item.get('type')}'"
    value, error = normalize_threat_value(threat_type, item.get("indicator", item.get("value")))
    if error:
        return None, f"invalid {threat_type} value: {error}"
    severity = severity_from(item)
    if severity is None:
        return None, "missing severity/score"
    confidence = item.get("confidence")
    if not (isinstance(confidence, int) and not isinstance(confidence, bool) and 0 <= confidence <= 100):
        confidence = None
    tags = item.get("tags") or []
    tags = ", ".join(str(t).strip() for t in tags if str(t).strip()) if isinstance(tags, list) else str(tags)
    description = str(item.get("description") or "").strip()[:1000] or (
        f"Indicator imported from {feed_name}" + (f" ({tags})" if tags else ""))
    return {
        "threat_type": threat_type, "threat_value": value, "severity_level": severity,
        "description": description, "confidence": confidence, "tags": tags or None,
        "first_seen": item.get("first_seen"), "last_seen": item.get("last_seen"),
        "feed_reference": item.get("id") or item.get("reference"),
    }, None


# ---------------------------------------------------------------- storing
def _record_import(conn, feed_name, url, status, received, added, enriched, rejected, started, error, user_id):
    cur = conn.execute(
        "INSERT INTO threat_feed_imports (feed_name, feed_url, status, indicators_received, indicators_added, "
        "indicators_enriched, indicators_rejected, duration_ms, error_message, requested_by) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (feed_name, url, status, received, added, enriched, rejected,
         int((time.perf_counter() - started) * 1000), error, user_id))
    return cur.lastrowid


def record_failure(feed_name, url, error, started, user_id):
    conn = connect_to_db()
    try:
        import_id = _record_import(conn, feed_name, url, "Failed", 0, 0, 0, 0, started, error, user_id)
        conn.commit()
        return import_id
    finally:
        conn.close()


def store(indicators, feed_name, url, received, rejected, started, user_id):
    """Add new indicators and enrich existing ones in ONE transaction.

    The existing (type, value) pairs are loaded with a single query into a dict, so the batch needs no
    per-indicator duplicate lookup, connection or commit (see the Sprint II optimization in the report)."""
    source = f"Feed: {feed_name}"
    added, enriched = [], []
    conn = connect_to_db()
    try:
        existing = {(r["threat_type"], r["threat_value"].lower()): (r["threat_id"], r["severity_level"])
                    for r in conn.execute("SELECT threat_id, threat_type, threat_value, severity_level FROM threats")}
        status = "Partial" if rejected else "Success"
        import_id = _record_import(conn, feed_name, url, status, received, 0, 0, len(rejected), started, None, user_id)
        for ind in indicators:
            key = (ind["threat_type"], ind["threat_value"].lower())
            if key in existing:
                threat_id, severity = existing[key]
                if SEVERITY_RANK[ind["severity_level"]] > SEVERITY_RANK[severity]:  # the feed knows it is worse
                    conn.execute("UPDATE threats SET severity_level = ? WHERE threat_id = ?",
                                 (ind["severity_level"], threat_id))
                    existing[key] = (threat_id, ind["severity_level"])
                enriched.append({"threat_id": threat_id, "threat_value": ind["threat_value"],
                                 "severity_level": existing[key][1]})
            else:
                cur = conn.execute(
                    "INSERT INTO threats (threat_type, threat_value, description, severity_level, source) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (ind["threat_type"], ind["threat_value"], ind["description"], ind["severity_level"], source))
                threat_id = cur.lastrowid
                existing[key] = (threat_id, ind["severity_level"])
                added.append({"threat_id": threat_id, "threat_type": ind["threat_type"],
                              "threat_value": ind["threat_value"], "severity_level": ind["severity_level"]})
            conn.execute(
                "INSERT INTO threat_enrichments (threat_id, feed_name, confidence, tags, first_seen, last_seen, "
                "feed_reference, import_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(threat_id, feed_name) DO UPDATE SET confidence = excluded.confidence, "
                "tags = excluded.tags, first_seen = excluded.first_seen, last_seen = excluded.last_seen, "
                "feed_reference = excluded.feed_reference, import_id = excluded.import_id, updated_at = datetime('now')",
                (threat_id, feed_name, ind["confidence"], ind["tags"], ind["first_seen"], ind["last_seen"],
                 ind["feed_reference"], import_id))
        conn.execute("UPDATE threat_feed_imports SET indicators_added = ?, indicators_enriched = ?, duration_ms = ? "
                     "WHERE import_id = ?",
                     (len(added), len(enriched), int((time.perf_counter() - started) * 1000), import_id))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return import_id, added, enriched


def sync(feed_name, user_id, timeout=None):
    """Fetch, normalize and store one configured feed. Returns a summary dict; raises FeedError on failure
    (the failure is recorded first)."""
    url = configured_feeds()[feed_name]
    timeout = timeout if timeout is not None else feed_timeout()
    started = time.perf_counter()
    try:
        items = fetch(url, timeout)
    except FeedError as e:
        e.import_id = record_failure(feed_name, url, e.message, started, user_id)
        raise

    indicators, rejected, seen = [], [], set()
    for position, item in enumerate(items):
        indicator, reason = normalize(item, feed_name)
        if indicator is None:
            rejected.append({"position": position, "item": item if isinstance(item, dict) else str(item),
                             "reason": reason})
            continue
        key = (indicator["threat_type"], indicator["threat_value"].lower())
        if key in seen:
            rejected.append({"position": position, "item": item, "reason": "duplicate inside the feed"})
            continue
        seen.add(key)
        indicators.append(indicator)

    import_id, added, enriched = store(indicators, feed_name, url, len(items), rejected, started, user_id)
    return {
        "import_id": import_id, "feed": feed_name, "source_recorded_as": f"Feed: {feed_name}",
        "status": "Partial" if rejected else "Success",
        "received": len(items), "added": len(added), "enriched": len(enriched), "rejected": len(rejected),
        "duration_ms": int((time.perf_counter() - started) * 1000),
        "added_indicators": added, "enriched_indicators": enriched, "rejected_indicators": rejected,
    }
