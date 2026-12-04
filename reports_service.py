# Service 6: Security Reports Service
# Zeinab Harb
#
# Reports are read-only aggregations over the shared database tables owned by the other services:
#   users (Service 1), assets (Service 2), incidents (Service 3), threats (Service 4),
#   logs (Service 5) and vulnerabilities (Service 7).
# Every group-by result lists all allowed values, including those with a count of 0, so the numbers can be
# checked directly against the database.
#
# Sprint II (Zeinab Harb):
#   - Caching: every report goes through report_cache (HIT/MISS in the "cache" field and the X-Cache header);
#     GET /reports/cache shows the statistics and DELETE /reports/cache clears it.
#   - Optimization (activity report): the most active users are aggregated first and only the top 5 are
#     joined with users (Sprint I joined every log row before grouping), and the per-service counts are
#     served by the covering index idx_logs_service instead of sorting the whole logs table.
from datetime import datetime, timezone

from flask import Blueprint, g, request

from assets_service import ASSET_STATUSES, ASSET_TYPES, CRITICALITY_LEVELS
from common import ADMIN, AUDITOR, ApiError, require_roles, set_developer, success, write_log
from database import connect_to_db
from incidents_service import CATEGORIES as INCIDENT_CATEGORIES
from models import AuditLog, Incident, Threat
from report_cache import report_cache

DEVELOPER = "Zeinab Harb"
SERVICE = "Security Reports"
SEVERITIES = ["Low", "Medium", "High", "Critical"]
VULNERABILITY_STATUSES = ["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]
CLOSED_STATES = ("Resolved", "Closed")  # anything else counts as still open
RECENT_LIMIT = 5
TOP_LIMIT = 5

reports_bp = Blueprint("reports", __name__)
set_developer(reports_bp, DEVELOPER)


# ---------------------------------------------------------------- query helpers
class ReportQueries:
    """Small read-only helper around one database connection. Table/column names are fixed in this file;
    user input never reaches these queries."""

    def __init__(self, conn):
        self.conn = conn

    def count(self, table, where="", params=()):
        sql = f"SELECT COUNT(*) FROM {table}" + (f" WHERE {where}" if where else "")
        return self.conn.execute(sql, params).fetchone()[0]

    def group(self, table, column, allowed):
        """{value: count} for every allowed value (0 when absent)."""
        result = {value: 0 for value in allowed}
        for row in self.conn.execute(f"SELECT {column}, COUNT(*) FROM {table} GROUP BY {column}"):
            result[row[0]] = row[1]
        return result

    def rows(self, sql, params=()):
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _refresh_requested():
    """Optional ?refresh=true|false (rebuild the report instead of using the cache); anything else is a 400."""
    unknown = sorted(set(request.args) - {"refresh"})
    if unknown:
        raise ApiError("Unknown query parameters", 400, {p: "Allowed parameter: refresh=true|false" for p in unknown})
    value = request.args.get("refresh", "false").strip().lower()
    if value not in ("true", "false"):
        raise ApiError("Invalid query parameter", 400, {"refresh": "Must be true or false"})
    return value == "true"


def _report(name, key, tables, builder):
    """Build the report through the cache. builder(q) returns the report data; tables are the ones it reads."""
    refresh = _refresh_requested()
    def build():
        conn = connect_to_db()
        try:
            return {"generated_at": _now(), **builder(ReportQueries(conn))}
        finally:
            conn.close()

    data, cache_info = report_cache.get_or_build(key, tables, build, refresh)
    body = {"report": name, "generated_at": data["generated_at"], "generated_by": g.current_user["username"],
            **{k: v for k, v in data.items() if k != "generated_at"}, "cache": cache_info}
    response, status = success(f"{name} generated successfully", body)
    response.headers["X-Cache"] = cache_info["status"]
    response.headers["X-Report-Build-Time-Ms"] = str(cache_info["build_time_ms"])
    return response, status


CLOSED_PARAMS = CLOSED_STATES
NOT_CLOSED = f"status NOT IN ({', '.join('?' for _ in CLOSED_STATES)})"


# ---------------------------------------------------------------- 1. Generate Security Summary Report (Zeinab Harb)
def _summary_data(q):
    return {
        "users": q.count("users"),
        "active_users": q.count("users", "account_status = 'Active'"),
        "assets": q.count("assets"),
        "critical_assets": q.count("assets", "criticality_level = 'Critical'"),
        "incidents": q.count("incidents"),
        "open_incidents": q.count("incidents", NOT_CLOSED, CLOSED_PARAMS),
        "critical_open_incidents": q.count("incidents", f"severity = 'Critical' AND {NOT_CLOSED}", CLOSED_PARAMS),
        "threats": q.count("threats"),
        "critical_threats": q.count("threats", "severity_level = 'Critical'"),
        "vulnerabilities": q.count("vulnerabilities"),
        "open_vulnerabilities": q.count("vulnerabilities", NOT_CLOSED, CLOSED_PARAMS),
        "audit_log_records": q.count("logs"),
        "failed_logins": q.count("logs", "action_performed = 'LOGIN_FAILED'"),
        "unauthorized_access_attempts": q.count("logs", "action_performed = 'UNAUTHORIZED_ACCESS'"),
        "recent_security_activities": q.rows(
            "SELECT l.log_id, l.timestamp, u.username, l.action_performed, l.severity_level, l.related_service "
            "FROM logs l LEFT JOIN users u ON u.user_id = l.user_id ORDER BY l.log_id DESC LIMIT ?",
            (RECENT_LIMIT,)),
    }


@reports_bp.route("/reports/summary", methods=["GET"])
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def summary_report():
    return _report("Security Summary Report", "summary",
                   ["users", "assets", "incidents", "threats", "vulnerabilities", "logs"], _summary_data)


# ---------------------------------------------------------------- 2. Generate Incident Report (Zeinab Harb)
def _incident_data(q):
    return {
        "total_incidents": q.count("incidents"),
        "open_incidents": q.count("incidents", NOT_CLOSED, CLOSED_PARAMS),
        "unassigned_incidents": q.count("incidents", "assigned_analyst_id IS NULL"),
        "incidents_by_severity": q.group("incidents", "severity", SEVERITIES),
        "incidents_by_status": q.group("incidents", "status", Incident.STATUS_FLOW),
        "incidents_by_category": q.group("incidents", "category", INCIDENT_CATEGORIES),
        "recent_incidents": q.rows(
            "SELECT incident_id, title, severity, status, creation_date FROM incidents "
            "ORDER BY incident_id DESC LIMIT ?", (RECENT_LIMIT,)),
    }


@reports_bp.route("/reports/incidents", methods=["GET"])
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def incident_report():
    return _report("Incident Report", "incidents", ["incidents"], _incident_data)


# ---------------------------------------------------------------- 3. Generate Asset Report (Zeinab Harb)
def _asset_data(q):
    return {
        "total_assets": q.count("assets"),
        "critical_assets": q.count("assets", "criticality_level = 'Critical'"),
        "critical_asset_list": q.rows(
            "SELECT asset_id, asset_name, asset_type, ip_address, status FROM assets "
            "WHERE criticality_level = 'Critical' ORDER BY asset_id"),
        "assets_by_type": q.group("assets", "asset_type", ASSET_TYPES),
        "assets_by_criticality": q.group("assets", "criticality_level", CRITICALITY_LEVELS),
        "assets_by_status": q.group("assets", "status", ASSET_STATUSES),
    }


@reports_bp.route("/reports/assets", methods=["GET"])
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def asset_report():
    return _report("Asset Report", "assets", ["assets"], _asset_data)


# ---------------------------------------------------------------- 4. Generate Threat Report (Zeinab Harb)
def _threat_data(q):
    return {
        "total_threats": q.count("threats"),
        "threats_by_severity": q.group("threats", "severity_level", Threat.SEVERITIES),
        "threats_by_type": q.group("threats", "threat_type", Threat.TYPES),
        "recently_added_threats": q.rows(
            "SELECT threat_id, threat_type, threat_value, severity_level, source, date_added FROM threats "
            "ORDER BY date_added DESC, threat_id DESC LIMIT ?", (RECENT_LIMIT,)),
    }


@reports_bp.route("/reports/threats", methods=["GET"])
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def threat_report():
    return _report("Threat Report", "threats", ["threats"], _threat_data)


# ---------------------------------------------------------------- 5. Generate Vulnerability Report (Zeinab Harb)
def _vulnerability_data(q):
    average = q.conn.execute("SELECT AVG(cvss_score) FROM vulnerabilities").fetchone()[0]
    return {
        "total_vulnerabilities": q.count("vulnerabilities"),
        "vulnerabilities_by_severity": q.group("vulnerabilities", "severity_level", SEVERITIES),
        "vulnerabilities_by_status": q.group("vulnerabilities", "status", VULNERABILITY_STATUSES),
        "critical_vulnerabilities": q.count("vulnerabilities", "severity_level = 'Critical'"),
        "critical_vulnerability_list": q.rows(
            "SELECT v.vulnerability_id, v.title, v.cve_identifier, v.cvss_score, v.status, "
            "v.affected_asset_id, a.asset_name AS affected_asset_name "
            "FROM vulnerabilities v LEFT JOIN assets a ON a.asset_id = v.affected_asset_id "
            "WHERE v.severity_level = 'Critical' ORDER BY v.cvss_score DESC, v.vulnerability_id"),
        "average_cvss_score": round(average, 2) if average is not None else None,
    }


@reports_bp.route("/reports/vulnerabilities", methods=["GET"])
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def vulnerability_report():
    return _report("Vulnerability Report", "vulnerabilities", ["vulnerabilities", "assets"], _vulnerability_data)


# ---------------------------------------------------------------- 6. Generate Activity Report (Zeinab Harb)
ACTIVE_USERS_SQL = (
    "SELECT t.user_id, u.username, t.activities FROM "
    "(SELECT user_id, COUNT(*) AS activities FROM logs WHERE user_id IS NOT NULL "
    " GROUP BY user_id ORDER BY activities DESC, user_id LIMIT ?) t "
    "LEFT JOIN users u ON u.user_id = t.user_id ORDER BY t.activities DESC, t.user_id")


def _activity_data(q):
    successful = q.count("logs", "action_performed = 'LOGIN_SUCCESS'")
    failed = q.count("logs", "action_performed = 'LOGIN_FAILED'")
    return {
        "total_user_activities": q.count("logs"),
        "login_attempts": successful + failed,
        "successful_logins": successful,
        "failed_login_attempts": failed,
        "unauthorized_access_attempts": q.count("logs", "action_performed = 'UNAUTHORIZED_ACCESS'"),
        "most_performed_actions": q.rows(
            "SELECT action_performed AS action, COUNT(*) AS count FROM logs "
            "GROUP BY action_performed ORDER BY count DESC, action LIMIT ?", (TOP_LIMIT,)),
        # Sprint II: group the logs first, then join users for the top 5 only (not for every log row)
        "most_active_users": q.rows(ACTIVE_USERS_SQL, (TOP_LIMIT,)),
        "activities_by_severity": q.group("logs", "severity_level", AuditLog.SEVERITIES),
        "activities_by_service": q.rows(  # covering index idx_logs_service (Sprint II)
            "SELECT related_service AS service, COUNT(*) AS count FROM logs "
            "GROUP BY related_service ORDER BY count DESC, service"),
    }


@reports_bp.route("/reports/activity", methods=["GET"])
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def activity_report():
    return _report("Activity Report", "activity", ["logs", "users"], _activity_data)


# ---------------------------------------------------------------- Cache management (Zeinab Harb, Sprint II)
@reports_bp.route("/reports/cache", methods=["GET"])
@require_roles(ADMIN, AUDITOR, service=SERVICE)
def cache_stats():
    return success("Report cache statistics", report_cache.stats())


@reports_bp.route("/reports/cache", methods=["DELETE"])
@require_roles(ADMIN, service=SERVICE)
def clear_cache():
    removed = report_cache.clear()
    write_log(g.current_user["user_id"], "REPORT_CACHE_CLEARED",
              f"Report cache cleared by '{g.current_user['username']}' ({removed} cached report(s) removed)",
              "Information", SERVICE)
    return success(f"Report cache cleared ({removed} cached report(s) removed)", {"removed": removed})
