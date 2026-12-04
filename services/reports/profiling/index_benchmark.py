# Enhancement: Database Indexing - justification with EXPLAIN QUERY PLAN and query times (Services 4-6)
# Zeinab Harb
#
#   python profiling/index_benchmark.py        (from services/reports)
# Builds a large throwaway database WITHOUT the Sprint II indexes, runs the high-use queries of the
# Threat Intelligence, Audit Logging and Reports services, then creates the indexes from schema.sql
# (CREATE INDEX ... idx_*) and runs the same queries again. For every query it prints the query plan
# (SCAN = reads the whole table, SEARCH ... USING INDEX = jumps to the matching rows) and the times.
import os
import re
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..")))

from zh_profiling import ROOT, banner, end_sections, build_large_db, print_table  # noqa: E402

TAG = "Zeinab Harb - Security Reports - Database Indexing enhancement"
RESULTS = os.path.join(HERE, "results")
os.makedirs(RESULTS, exist_ok=True)
SIZES = {"logs": 300000, "threats": 50000, "incidents": 50000, "vulnerabilities": 50000, "users": 500}
REPEAT = 20

# (service, what it is used for, index that serves it, SQL, params)
QUERIES = [
    ("Reports", "critical threats count", "idx_threats_severity",
     "SELECT COUNT(*) FROM threats WHERE severity_level = ?", ("Critical",)),
    ("Threats", "search by severity (full rows)", "idx_threats_severity",
     "SELECT * FROM threats WHERE severity_level = ? ORDER BY threat_id", ("Critical",)),
    ("Threats/Reports", "recently added threats", "idx_threats_date_added",
     "SELECT threat_id, threat_value, date_added FROM threats ORDER BY date_added DESC LIMIT 5", ()),
    ("Logs", "search by date (one day)", "idx_logs_timestamp",
     "SELECT l.*, u.username FROM logs l LEFT JOIN users u ON u.user_id = l.user_id "
     "WHERE l.timestamp >= ? AND l.timestamp < date(?, '+1 day') ORDER BY l.log_id DESC", ("2026-02-01", "2026-02-01")),
    ("Logs", "logs of one user", "idx_logs_user",
     "SELECT * FROM logs WHERE user_id = ? ORDER BY log_id DESC", (2,)),
    ("Reports", "failed logins count", "idx_logs_action",
     "SELECT COUNT(*) FROM logs WHERE action_performed = ?", ("LOGIN_FAILED",)),
    ("Logs", "search by severity", "idx_logs_severity",
     "SELECT * FROM logs WHERE severity_level = ? ORDER BY log_id DESC", ("Critical",)),
    ("Reports", "incidents by status", "idx_incidents_status_sev",
     "SELECT status, COUNT(*) FROM incidents GROUP BY status", ()),
    ("Reports", "open critical incidents", "idx_incidents_status_sev",
     "SELECT COUNT(*) FROM incidents WHERE status = ? AND severity = ?", ("Open", "Critical")),
    ("Reports", "incidents created since a date", "idx_incidents_creation_date",
     "SELECT COUNT(*) FROM incidents WHERE creation_date >= ?", ("2026-06-01",)),
    ("Vulnerabilities", "lookup by CVE ID", "idx_vulns_cve",
     "SELECT * FROM vulnerabilities WHERE cve_identifier = ?", ("CVE-2026-12345",)),
    ("Reports", "vulnerabilities by severity", "idx_vulns_severity_status",
     "SELECT severity_level, COUNT(*) FROM vulnerabilities GROUP BY severity_level", ()),
]


def plan(conn, sql, params):
    return "; ".join(row[3] for row in conn.execute(f"EXPLAIN QUERY PLAN {sql}", params))


def time_query(conn, sql, params):
    conn.execute(sql, params).fetchall()  # warm-up
    started = time.perf_counter()
    for _ in range(REPEAT):
        conn.execute(sql, params).fetchall()
    return (time.perf_counter() - started) * 1000 / REPEAT


def index_statements():
    schema = open(os.path.join(ROOT, "schema.sql")).read()
    return re.findall(r"CREATE INDEX IF NOT EXISTS idx_\w+\s+ON \w+ \([^)]*\);", schema)


banner(f"{TAG} - building a database without the indexes")
path = build_large_db(SIZES, with_indexes=False)
conn = sqlite3.connect(path)
print(f"Rows: {SIZES['logs']:,} logs, {SIZES['threats']:,} threats, {SIZES['incidents']:,} incidents, "
      f"{SIZES['vulnerabilities']:,} vulnerabilities")
print("Indexes present:", [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index' "
                                                       "AND name LIKE 'idx_%'")] or "none")

before = {i: (plan(conn, q[3], q[4]), time_query(conn, q[3], q[4])) for i, q in enumerate(QUERIES)}

banner(f"{TAG} - creating the indexes")
for statement in index_statements():
    started = time.perf_counter()
    conn.execute(statement)
    print(f"{statement}   ({(time.perf_counter() - started) * 1000:.0f} ms)")
conn.execute("ANALYZE")
conn.commit()
after = {i: (plan(conn, q[3], q[4]), time_query(conn, q[3], q[4])) for i, q in enumerate(QUERIES)}

banner(f"{TAG} - EXPLAIN QUERY PLAN before and after")
for i, (service, purpose, index, sql, params) in enumerate(QUERIES):
    print(f"[{i + 1}] {service}: {purpose}  (index: {index})")
    print(f"     before: {before[i][0]}")
    print(f"     after : {after[i][0]}")

banner(f"{TAG} - query time before and after (average of {REPEAT} runs)")
rows = []
for i, (service, purpose, index, sql, params) in enumerate(QUERIES):
    b, a = before[i][1], after[i][1]
    rows.append([i + 1, f"{service}: {purpose}", f"{b:.2f}", f"{a:.2f}", f"x{b / max(a, 0.001):.1f}",
                 "yes" if index in after[i][0] or "COVERING INDEX" in after[i][0] else "no"])
print_table(rows, ["#", "Query", "Before (ms)", "After (ms)", "Speed-up", "Uses new index"])

conn.execute("VACUUM")
conn.close()
print(f"\nCost: indexes add write work on INSERT and disk space (database is now {os.path.getsize(path) / 1e6:.1f} MB).")
with open(os.path.join(RESULTS, "index_benchmark.txt"), "w") as f:
    for i, q in enumerate(QUERIES):
        f.write(f"{i + 1}\t{q[0]}: {q[1]}\t{before[i][1]:.3f}\t{after[i][1]:.3f}\t{before[i][0]}\t{after[i][0]}\n")
print(f"Results saved in {RESULTS}")
end_sections()
