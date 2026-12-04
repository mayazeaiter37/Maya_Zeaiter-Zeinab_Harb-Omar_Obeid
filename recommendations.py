# Security Response Recommendation (Sprint II, Professional Enhancement 3)
# Omar Obeid
#
# Suggests a response playbook and a remediation priority from severity, CVSS score and asset context.
# The rules are deterministic and explained in every answer ("rationale"), so an analyst can check them.
#
# Priority score (0-10):
#   base        = CVSS score, or the severity's typical score when there is none (Low 2, Medium 5, High 7.5, Critical 9.5)
#   x asset     = criticality weight (Low 0.8, Medium 1.0, High 1.15, Critical 1.3)
#   + status    = Active 0, Under Maintenance -0.5, Inactive -1.5 (an offline asset is less exposed)
#   + exposure  = +0.5 if the asset has another open High/Critical vulnerability, +0.5 if it has an open incident
#   Level: >= 9 P1 (fix within 24 h), >= 7 P2 (72 h), >= 4 P3 (14 days), else P4 (30 days)
#
# Playbook match (per playbook): +50 same incident category, +30 same severity (-10 per level apart, min 0),
#   +5 if it already has response steps; playbooks under 30 points are not suggested. Vulnerabilities have no incident category, so one is inferred from
#   keywords in the title/description (e.g. "remote code execution" -> Malware Infection).
from datetime import datetime, timedelta, timezone
from decimal import ROUND_HALF_UP, Decimal

from database import connect_to_db

RULES_VERSION = "2026.12-v1"
SEVERITIES = ["Low", "Medium", "High", "Critical"]
SEVERITY_BASE = {"Low": 2.0, "Medium": 5.0, "High": 7.5, "Critical": 9.5}
CRITICALITY_WEIGHT = {"Low": 0.8, "Medium": 1.0, "High": 1.15, "Critical": 1.3}
STATUS_ADJUSTMENT = {"Active": 0.0, "Under Maintenance": -0.5, "Inactive": -1.5}
LEVELS = [(9.0, "P1", "Critical", 24), (7.0, "P2", "High", 72), (4.0, "P3", "Medium", 14 * 24),
          (0.0, "P4", "Low", 30 * 24)]
CATEGORY_KEYWORDS = [  # first match wins
    ("Malware Infection", ("ransomware", "malware", "trojan", "remote code execution", "code execution", "rce",
                           "heap overflow", "buffer overflow", "jndi")),
    ("Account Compromise", ("account creation", "admin account", "credential", "password", "session")),
    ("Unauthorized Access", ("unauthenticated", "authentication bypass", "privilege", "remote access", "login",
                             "access control")),
    ("Phishing Attack", ("phishing", "spoof")),
    ("Data Leakage", ("leak", "disclosure", "exposure", "weak cipher", "rc4", "cipher", "plaintext")),
    ("Denial of Service", ("denial of service", "dos", "resource exhaustion", "crash")),
]


def severity_for_score(score):
    return "Critical" if score >= 9.0 else "High" if score >= 7.0 else "Medium" if score >= 4.0 else "Low"


def infer_category(text):
    lowered = (text or "").lower()
    for category, words in CATEGORY_KEYWORDS:
        hit = next((w for w in words if w in lowered), None)
        if hit:
            return category, f"keyword '{hit}'"
    return "Other", "no keyword matched"


def asset_context(conn, asset_id, exclude_vulnerability_id=None):
    asset = conn.execute("SELECT asset_id, asset_name, criticality_level, status FROM assets WHERE asset_id = ?",
                         (asset_id,)).fetchone()
    if asset is None:
        return None
    other_vulns = conn.execute(
        "SELECT COUNT(*) FROM vulnerabilities WHERE affected_asset_id = ? AND vulnerability_id != ? "
        "AND severity_level IN ('High', 'Critical') AND status NOT IN ('Resolved', 'Closed')",
        (asset_id, exclude_vulnerability_id or 0)).fetchone()[0]
    open_incidents = conn.execute("SELECT COUNT(*) FROM incidents WHERE asset_id = ? AND status NOT IN "
                                  "('Resolved', 'Closed')", (asset_id,)).fetchone()[0]
    return {**dict(asset), "other_open_high_vulnerabilities": other_vulns, "open_incidents": open_incidents}


def priority(severity, cvss_score, asset):
    rationale = []
    if cvss_score is not None:
        base = float(cvss_score)
        rationale.append(f"base {base} = CVSS score")
    else:
        base = SEVERITY_BASE[severity]
        rationale.append(f"base {base} = typical score for severity {severity} (no CVSS score given)")
    score = base
    if asset:
        weight = CRITICALITY_WEIGHT[asset["criticality_level"]]
        score *= weight
        rationale.append(f"x {weight} for asset criticality {asset['criticality_level']}")
        adjustment = STATUS_ADJUSTMENT.get(asset["status"], 0.0)
        if adjustment:
            score += adjustment
            rationale.append(f"{adjustment:+} because the asset is {asset['status']}")
        if asset["other_open_high_vulnerabilities"]:
            score += 0.5
            rationale.append(f"+0.5: asset has {asset['other_open_high_vulnerabilities']} other open High/Critical "
                             f"vulnerability(ies)")
        if asset["open_incidents"]:
            score += 0.5
            rationale.append(f"+0.5: asset has {asset['open_incidents']} open incident(s)")
    else:
        rationale.append("no asset given: criticality weight 1.0")
    # half-up rounding on the decimal value: 7.5 x 1.3 - 1.5 = 8.25 -> 8.3 (float round() would give 8.2)
    score = float(Decimal(repr(round(min(10.0, max(0.0, score)), 9))).quantize(Decimal("0.1"), ROUND_HALF_UP))
    threshold, code, label, sla_hours = next(level for level in LEVELS if score >= level[0])
    rationale.append(f"score {score} >= {threshold} -> {code} ({label}), remediate within {sla_hours} hours")
    due = (datetime.now(timezone.utc) + timedelta(hours=sla_hours)).strftime("%Y-%m-%d %H:%M:%S")
    return {"score": score, "level": code, "label": label, "sla_hours": sla_hours, "remediate_by": due,
            "rationale": rationale}


def rank_playbooks(conn, category, severity, limit=3):
    rows = conn.execute("SELECT p.playbook_id, p.playbook_name, p.incident_category, p.severity_level, "
                        "COUNT(ra.action_id) AS steps FROM playbooks p "
                        "LEFT JOIN response_actions ra ON ra.playbook_id = p.playbook_id "
                        "GROUP BY p.playbook_id ORDER BY p.playbook_id").fetchall()
    ranked = []
    for row in rows:
        score, reasons = 0, []
        if row["incident_category"] == category:
            score += 50
            reasons.append(f"+50 same category ({category})")
        distance = abs(SEVERITIES.index(row["severity_level"]) - SEVERITIES.index(severity))
        severity_points = max(0, 30 - 10 * distance)
        if severity_points:
            score += severity_points
            reasons.append(f"+{severity_points} severity {row['severity_level']} vs {severity}")
        if row["steps"]:
            score += 5
            reasons.append(f"+5 has {row['steps']} response step(s)")
        if score >= 30:  # same category, or at least the exact severity (fallback when no category matches)
            ranked.append({"playbook_id": row["playbook_id"], "playbook_name": row["playbook_name"],
                           "incident_category": row["incident_category"], "severity_level": row["severity_level"],
                           "steps": row["steps"], "match_score": score, "reasons": reasons})
    ranked.sort(key=lambda p: (-p["match_score"], p["playbook_id"]))
    return ranked[:limit]


def recommend(context):
    """context: severity, cvss_score (or None), asset_id (or None), category, category_source, source."""
    conn = connect_to_db()
    try:
        asset = (asset_context(conn, context["asset_id"], context.get("vulnerability_id"))
                 if context.get("asset_id") else None)
        result = {"input": {k: v for k, v in context.items() if v is not None}, "asset_context": asset,
                  "priority": priority(context["severity"], context.get("cvss_score"), asset)}
        playbooks = rank_playbooks(conn, context["category"], context["severity"])
    finally:
        conn.close()
    result["recommended_playbook"] = playbooks[0] if playbooks else None
    result["alternatives"] = playbooks[1:]
    if not playbooks or playbooks[0]["incident_category"] != context["category"]:
        result["note"] = (f"No playbook covers category '{context['category']}' yet; consider creating one with "
                          f"POST /playbooks")
    result["rules_version"] = RULES_VERSION
    return result
