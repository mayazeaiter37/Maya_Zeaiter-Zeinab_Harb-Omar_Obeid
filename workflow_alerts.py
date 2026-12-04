# Incomplete Workflow Alerts (Sprint II, Professional Enhancement 1)
# Omar Obeid
#
# A response action that stays Pending longer than WORKFLOW_ALERT_THRESHOLD_MINUTES is "abandoned".
# A scan finds those actions and notifies the responsible user: the assigned responder, or the playbook's
# creator when the step is unassigned. Each action is alerted at most once: the alert row is claimed with
# INSERT OR IGNORE on workflow_alerts (UNIQUE action_id) BEFORE the notification is sent, so repeated or
# concurrent scans never send a duplicate.
#
# Scans run from POST /playbooks/alerts/scan, from `python workflow_alerts.py` (cron), or every
# WORKFLOW_ALERT_SCAN_INTERVAL_SECONDS in a background thread of the playbooks service (0 = off).
import os
import sys
import threading

from flask import current_app, has_app_context

from common import write_log
from config import get_setting
from database import connect_to_db
from notifications_service import send_notification

SERVICE = "Security Playbook and Response Automation"
DEFAULT_THRESHOLD_MINUTES = 24 * 60


def setting(name, default):
    if has_app_context() and current_app.config.get(name) not in (None, ""):
        return int(current_app.config[name])
    return int(get_setting(name, str(default)))


def threshold_minutes():
    return setting("WORKFLOW_ALERT_THRESHOLD_MINUTES", DEFAULT_THRESHOLD_MINUTES)


def find_overdue(conn, minutes):
    """Pending actions older than `minutes`, with who is responsible and whether an alert already exists."""
    return conn.execute(
        "SELECT ra.action_id, ra.playbook_id, ra.step_number, ra.action_description, ra.assigned_user_id, "
        "       t.pending_since, p.playbook_name, p.severity_level, p.created_by, wa.alert_id, "
        "       COALESCE(ra.assigned_user_id, p.created_by) AS responsible_id, u.username, u.account_status, "
        "       CAST((julianday('now') - julianday(t.pending_since)) * 1440 AS INTEGER) AS pending_minutes "
        "FROM response_actions ra "
        "JOIN response_action_tracking t ON t.action_id = ra.action_id "
        "JOIN playbooks p ON p.playbook_id = ra.playbook_id "
        "LEFT JOIN workflow_alerts wa ON wa.action_id = ra.action_id "
        "LEFT JOIN users u ON u.user_id = COALESCE(ra.assigned_user_id, p.created_by) "
        "WHERE ra.status = 'Pending' AND t.pending_since <= datetime('now', ?) "
        "ORDER BY t.pending_since, ra.action_id", (f"-{int(minutes)} minutes",)).fetchall()


def _claim(conn, row, minutes):
    """True if this scan won the right to alert for the action (first and only time)."""
    cur = conn.execute("INSERT OR IGNORE INTO workflow_alerts (action_id, playbook_id, user_id, pending_since, "
                       "threshold_minutes) VALUES (?, ?, ?, ?, ?)",
                       (row["action_id"], row["playbook_id"], row["responsible_id"], row["pending_since"], minutes))
    conn.commit()
    return cur.rowcount == 1


def run_scan(minutes=None, triggered_by=None):
    minutes = threshold_minutes() if minutes is None else minutes
    report = {"threshold_minutes": minutes, "overdue": 0, "alerted": [], "already_alerted": [], "skipped": []}
    conn = connect_to_db()
    try:
        rows = find_overdue(conn, minutes)
        report["overdue"] = len(rows)
        for row in rows:
            item = {"action_id": row["action_id"], "playbook_id": row["playbook_id"],
                    "playbook_name": row["playbook_name"], "step_number": row["step_number"],
                    "pending_since": row["pending_since"], "pending_minutes": row["pending_minutes"]}
            if row["alert_id"] is not None:
                report["already_alerted"].append({**item, "alert_id": row["alert_id"]})
                continue
            if row["responsible_id"] is None or row["account_status"] != "Active":
                reason = ("no assigned user and the playbook has no creator" if row["responsible_id"] is None
                          else f"responsible user '{row['username']}' is {row['account_status']}")
                report["skipped"].append({**item, "reason": reason})
                continue
            if not _claim(conn, row, minutes):  # another scan alerted it a moment ago
                report["already_alerted"].append(item)
                continue
            notification = send_notification(
                row["responsible_id"], "Response action overdue",
                f"Step {row['step_number']} of playbook '{row['playbook_name']}' ({row['action_description']}) "
                f"has been Pending since {row['pending_since']} UTC, longer than {minutes} minute(s). "
                f"Please start it or reassign it.", "System Notification",
                "High" if row["severity_level"] in ("High", "Critical") else "Medium")
            conn.execute("UPDATE workflow_alerts SET notification_id = ? WHERE action_id = ?",
                         (notification.notification_id, row["action_id"]))
            conn.commit()
            write_log(triggered_by, "WORKFLOW_ALERT_SENT",
                      f"Action {row['action_id']} (playbook {row['playbook_id']}, step {row['step_number']}) pending "
                      f"{row['pending_minutes']} min > {minutes} min; notified '{row['username']}' "
                      f"(notification {notification.notification_id})", "Warning", SERVICE)
            report["alerted"].append({**item, "notified_user_id": row["responsible_id"],
                                      "notified_username": row["username"],
                                      "notification_id": notification.notification_id,
                                      "notified_because": "assigned user" if row["assigned_user_id"]
                                      else "playbook creator (step is unassigned)"})
    finally:
        conn.close()
    return report


def list_alerts():
    conn = connect_to_db()
    try:
        rows = conn.execute(
            "SELECT wa.*, u.username, p.playbook_name, ra.step_number, ra.status AS action_status "
            "FROM workflow_alerts wa JOIN users u ON u.user_id = wa.user_id "
            "JOIN playbooks p ON p.playbook_id = wa.playbook_id "
            "JOIN response_actions ra ON ra.action_id = wa.action_id ORDER BY wa.alert_id DESC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def start_background_scanner(app):
    """Daemon thread that scans every WORKFLOW_ALERT_SCAN_INTERVAL_SECONDS (0 disables it)."""
    with app.app_context():
        interval = setting("WORKFLOW_ALERT_SCAN_INTERVAL_SECONDS", 0)
    if interval <= 0:
        return None
    stop = threading.Event()

    def loop():
        while not stop.wait(interval):
            try:
                with app.app_context():
                    report = run_scan()
                    if report["alerted"]:
                        app.logger.info("Workflow alert scan: %d alert(s) sent", len(report["alerted"]))
            except Exception:  # keep the scanner alive; the error is in the service log
                app.logger.exception("Workflow alert scan failed")

    thread = threading.Thread(target=loop, name="workflow-alert-scanner", daemon=True)
    thread.start()
    app.logger.info("Workflow alert scanner started: every %ss, threshold %s min", interval,
                    setting("WORKFLOW_ALERT_THRESHOLD_MINUTES", DEFAULT_THRESHOLD_MINUTES))
    return stop


if __name__ == "__main__":  # cron entry point:  python workflow_alerts.py [threshold_minutes]
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import json
    print(json.dumps(run_scan(int(sys.argv[1]) if len(sys.argv) > 1 else None), indent=2))
