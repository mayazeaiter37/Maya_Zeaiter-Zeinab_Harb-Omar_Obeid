# Requirement 4 - Profiling and optimization of the Security Audit Logging Service (Service 5)
# Zeinab Harb
#
#   python profiling/run_profiling.py          (from services/logs; coverage runs through "make profile")
# 1. builds a large throwaway database (100,000 audit records)
# 2. cProfile of a realistic request workload
# 3. line_profiler of the listing/search code
# 4. memory_profiler of the listing code
# 5. before/after numbers of the optimization (N+1 username lookups -> one LEFT JOIN)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..")))

from zh_profiling import (banner, end_sections, build_large_db, count_queries, make_api, peak_memory_mb, print_table,  # noqa: E402
                          run_cprofile, run_line_profiler, run_memory_profiler, timed, use_db)

RESULTS = os.path.join(HERE, "results")
os.makedirs(RESULTS, exist_ok=True)
TAG = "Zeinab Harb - Security Audit Logging - Req 4 Profiling"
LOG = {"user_id": 1, "action_performed": "PROFILING_RUN", "description": "workload record",
       "severity_level": "Information", "related_service": "Security Audit Logging"}

banner(f"{TAG} - building the workload database")
db = build_large_db()
use_db(db)
import logs_service  # noqa: E402
from models import LogRepository, UserRepository  # noqa: E402

api = make_api([logs_service.logs_bp])
print(f"Database: {db}")
print("Rows: 100,000 synthetic audit records + seed data, 200 extra users")


def workload():
    for _ in range(3):
        api("get", "/logs", "auditor")
        api("get", "/logs/search?date=2026-01-15", "auditor")
        api("get", "/logs/search?user=admin_maya&severity=Warning", "admin")
        api("get", "/logs/user/2", "auditor")
        api("get", "/logs/1", "analyst")
        api("post", "/logs", json=LOG)


# ---------------------------------------------------------------- Sprint I code path, kept here to measure "before"
logs, users = LogRepository(), UserRepository()


def sprint1_with_user(log):
    data = log.to_dict()
    user = users.get_by_id(log.user_id) if log.user_id is not None else None  # one query + connection per log
    data["username"] = user.username if user else None
    return data


def sprint1_get_all_logs():
    rows = logs._query("SELECT * FROM logs ORDER BY log_id DESC")
    return [sprint1_with_user(logs._to_entity(r)) for r in rows]


def sprint1_search_by_date(day):
    rows = logs._query("SELECT * FROM logs WHERE date(timestamp) = ? ORDER BY log_id DESC", (day,))
    return [sprint1_with_user(logs._to_entity(r)) for r in rows]


def optimized_get_all_logs():
    return logs.get_all_with_users()


def optimized_search_by_date(day):
    return logs.filter(date=day)


# ---------------------------------------------------------------- 1. cProfile
banner(f"{TAG} - cProfile (workload: 18 requests, top 15 by cumulative time)")
run_cprofile(workload, os.path.join(RESULTS, "cprofile_logs.txt"))

# ---------------------------------------------------------------- 2. line_profiler
run_line_profiler([LogRepository.filter, LogRepository.get_all_with_users, logs_service.search_logs.__wrapped__],
                  lambda: (api("get", "/logs", "auditor"),
                           api("get", "/logs/search?date=2026-01-15&severity=Warning", "auditor")),
                  os.path.join(RESULTS, "line_profiler_logs.txt"), TAG)

# ---------------------------------------------------------------- 3. memory_profiler
banner(f"{TAG} - memory_profiler (GET /logs, 100,000+ records)")
run_memory_profiler(LogRepository.get_all_with_users, optimized_get_all_logs,
                    os.path.join(RESULTS, "memory_profiler_logs.txt"))

# ---------------------------------------------------------------- 4. optimization before / after
banner(f"{TAG} - optimization: N+1 username lookups replaced by one LEFT JOIN")
assert sprint1_get_all_logs() == optimized_get_all_logs(), "optimized result differs from Sprint I"
assert sprint1_search_by_date("2026-01-15") == optimized_search_by_date("2026-01-15")
print("Results are identical before and after the change.\n")

rows = []
for label, before, after in [
    ("GET /logs (all records)", sprint1_get_all_logs, optimized_get_all_logs),
    ("GET /logs/search?date=2026-01-15", lambda: sprint1_search_by_date("2026-01-15"),
     lambda: optimized_search_by_date("2026-01-15")),
]:
    t_before, _ = timed(before, repeat=1)
    t_after, _ = timed(after, repeat=5)
    q_before, q_after = count_queries(before), count_queries(after)
    m_before, m_after = peak_memory_mb(before), peak_memory_mb(after)
    rows.append([label, "before", t_before["best_ms"], q_before["statements"], q_before["connections"], m_before])
    rows.append(["", "after", t_after["best_ms"], q_after["statements"], q_after["connections"], m_after])
    rows.append(["", "speed-up", f"x{t_before['best_ms'] / max(t_after['best_ms'], 0.01):.1f}", "", "", ""])
print_table(rows, ["Operation", "Version", "Time (ms)", "SQL statements", "Connections", "Peak memory (MB)"])

with open(os.path.join(RESULTS, "optimization_logs.txt"), "w") as f:
    for r in rows:
        f.write("\t".join(str(x) for x in r) + "\n")
print(f"\nResults saved in {RESULTS}")
end_sections()
