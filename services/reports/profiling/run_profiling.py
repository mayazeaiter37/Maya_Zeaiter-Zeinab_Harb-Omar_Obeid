# Requirement 4 - Profiling and optimization of the Security Reports Service (Service 6)
# Zeinab Harb
#
#   python profiling/run_profiling.py          (from services/reports; coverage runs through "make profile")
# 1. builds a large throwaway database (100,000 logs, 20,000 incidents/threats/vulnerabilities)
# 2. cProfile of all six reports (cache off, so the real work is measured)
# 3. line_profiler of the summary and activity report builders
# 4. memory_profiler of the activity report
# 5. before/after numbers of the optimization (activity report: aggregate before joining users, and a
#    covering index for the per-service counts) and the time saved by the report cache (enhancement)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..")))

from zh_profiling import (banner, end_sections, build_large_db, make_api, peak_memory_mb, print_table,  # noqa: E402
                          run_cprofile, run_line_profiler, run_memory_profiler, timed, use_db)

RESULTS = os.path.join(HERE, "results")
os.makedirs(RESULTS, exist_ok=True)
TAG = "Zeinab Harb - Security Reports - Req 4 Profiling"
REPORTS = ["summary", "incidents", "assets", "threats", "vulnerabilities", "activity"]

banner(f"{TAG} - building the workload database")
db = build_large_db()
use_db(db)
import reports_service  # noqa: E402
from database import connect_to_db  # noqa: E402
from report_cache import report_cache  # noqa: E402
from reports_service import ReportQueries  # noqa: E402

api = make_api([reports_service.reports_bp])
print("Rows: 100,000 logs, 20,000 threats, 20,000 incidents, 20,000 vulnerabilities + seed data")


def workload():
    report_cache.enabled = False
    for _ in range(3):
        for r in REPORTS:
            api("get", f"/reports/{r}", "auditor")
    report_cache.enabled = True


# ---------------------------------------------------------------- Sprint I code, kept to measure "before"
SPRINT1_TOP_USERS = ("SELECT l.user_id, u.username, COUNT(*) AS activities FROM logs l "
                     "LEFT JOIN users u ON u.user_id = l.user_id WHERE l.user_id IS NOT NULL "
                     "GROUP BY l.user_id ORDER BY activities DESC, l.user_id LIMIT ?")


def sprint1_activity_data(q):
    """Sprint I activity report: every log row is joined with users before grouping, and the per-service
    counts sort the whole logs table (no index on related_service)."""
    data = reports_service._activity_data(q)
    data["most_active_users"] = q.rows(SPRINT1_TOP_USERS, (reports_service.TOP_LIMIT,))
    data["activities_by_service"] = q.rows(
        "SELECT related_service AS service, COUNT(*) AS count FROM logs NOT INDEXED "
        "GROUP BY related_service ORDER BY count DESC, service")
    return data


def with_queries(builder):
    def run():
        conn = connect_to_db()
        try:
            return builder(ReportQueries(conn))
        finally:
            conn.close()
    return run


# ---------------------------------------------------------------- 1. cProfile
banner(f"{TAG} - cProfile (6 reports x 3, cache disabled, top 15 by cumulative time)")
run_cprofile(workload, os.path.join(RESULTS, "cprofile_reports.txt"))

# ---------------------------------------------------------------- 2. line_profiler
run_line_profiler([reports_service._summary_data, reports_service._activity_data, ReportQueries.group],
                  lambda: (with_queries(reports_service._summary_data)(),
                           with_queries(reports_service._activity_data)()),
                  os.path.join(RESULTS, "line_profiler_reports.txt"), TAG)

# ---------------------------------------------------------------- 3. memory_profiler
banner(f"{TAG} - memory_profiler (activity report over 100,000 logs)")
run_memory_profiler(reports_service._activity_data, with_queries(reports_service._activity_data),
                    os.path.join(RESULTS, "memory_profiler_reports.txt"))

# ---------------------------------------------------------------- 4. optimization before / after
banner(f"{TAG} - optimization: activity report (aggregate before join + covering index for per-service counts)")
before_data, after_data = with_queries(sprint1_activity_data)(), with_queries(reports_service._activity_data)()
assert before_data == after_data, "the optimized activity report must return the same numbers"
print("The activity report returns identical data before and after the change.\n")
tb, _ = timed(with_queries(sprint1_activity_data), repeat=5)
ta, _ = timed(with_queries(reports_service._activity_data), repeat=5)
rows = [["Activity report (100,000 logs)", "before", tb["best_ms"], tb["avg_ms"],
         peak_memory_mb(with_queries(sprint1_activity_data))],
        ["", "after", ta["best_ms"], ta["avg_ms"], peak_memory_mb(with_queries(reports_service._activity_data))],
        ["", "speed-up", f"x{tb['best_ms'] / max(ta['best_ms'], 0.01):.1f}", f"x{tb['avg_ms'] / max(ta['avg_ms'], 0.01):.1f}", ""]]
print_table(rows, ["Report", "Version", "Best (ms)", "Average (ms)", "Peak memory (MB)"])
conn = connect_to_db()
for label, sql in [("before", SPRINT1_TOP_USERS), ("after", reports_service.ACTIVE_USERS_SQL)]:
    plan = "; ".join(r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + sql, (5,)))
    print(f"Most active users query plan {label}: {plan}")
conn.close()

banner(f"{TAG} - enhancement: report cache (miss vs hit over HTTP)")
report_cache.enabled = True
report_cache.clear()
report_cache.reset_stats()
cache_rows = []
for r in REPORTS:
    miss = api("get", f"/reports/{r}", "auditor")
    hit_time, hit = timed(lambda: api("get", f"/reports/{r}", "auditor"), repeat=5)
    cache_rows.append([r, miss.headers["X-Cache"], miss.get_json()["data"]["cache"]["build_time_ms"],
                       hit.headers["X-Cache"], hit_time["best_ms"]])
print_table(cache_rows, ["Report", "1st request", "Build time (ms)", "Next requests", "Response time (ms)"])
print(f"\nCache statistics: {report_cache.stats()['hits']} hits, {report_cache.stats()['misses']} misses, "
      f"{report_cache.stats()['time_saved_ms']} ms of report building saved")
with open(os.path.join(RESULTS, "optimization_reports.txt"), "w") as f:
    for r in rows + cache_rows:
        f.write("\t".join(str(x) for x in r) + "\n")
print(f"\nResults saved in {RESULTS}")
end_sections()
