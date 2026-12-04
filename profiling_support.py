# Shared profiling harness for the Sprint II service profiles (cProfile, line_profiler, memory_profiler)
# Maya Zeaiter
#
# Every run uses the SAME repeatable workload: a throw-away SQLite database with a fixed, large data set
# (no randomness), real service code called through the Flask test client, and a fixed number of requests.
# Results are written to services/<svc>/profiling/results/<label>/ so "before" and "after" can be compared.
import cProfile
import io
import json
import os
import platform
import pstats
import shutil
import statistics
import sys
import tempfile
import time
import tracemalloc

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
_TMP = tempfile.mkdtemp(prefix="secir-profile-")
os.environ["APP_ENV"] = "testing"
os.environ["SECURITY_DB_PATH"] = os.path.join(_TMP, "profile.db")

from line_profiler import LineProfiler  # noqa: E402
from memory_profiler import LineProfiler as MemoryLineProfiler  # noqa: E402
from memory_profiler import memory_usage, show_results  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

import database  # noqa: E402

# Workload size (kept constant between "before" and "after")
N_USERS = 2000
N_ASSETS = 1000
N_INCIDENTS = 5000
ASSETS_WITH_INCIDENTS = 50  # incidents are spread over the first 50 assets -> 100 incidents per asset
SEVERITIES = ["Low", "Medium", "High", "Critical"]


def build_database():
    """Deterministic data set. One password hash is reused: hashing is not what is being profiled."""
    database.init_db()
    conn = database.connect_to_db()
    pw = generate_password_hash("Admin@1234")
    conn.execute("INSERT INTO users (full_name, username, email, password_hash, department, role) VALUES "
                 "('Maya Zeaiter', 'admin_maya', 'maya.admin@company.com', ?, 'IT Security', "
                 "'Security Administrator')", (pw,))
    conn.executemany("INSERT INTO users (full_name, username, email, password_hash, department, role) "
                     "VALUES (?, ?, ?, ?, ?, ?)",
                     [(f"User {i}", f"user_{i}", f"user{i}@company.com", pw, f"Dept {i % 10}",
                       ["Security Analyst", "Regular User", "Auditor"][i % 3]) for i in range(2, N_USERS + 1)])
    conn.executemany("INSERT INTO assets (asset_name, asset_type, ip_address, owner_id, department, "
                     "criticality_level) VALUES (?, 'Server', ?, ?, 'IT Security', ?)",
                     [(f"Asset {i}", f"10.{i // 250}.{i % 250}.1", (i % N_USERS) + 1, SEVERITIES[i % 4])
                      for i in range(1, N_ASSETS + 1)])
    conn.executemany("INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, "
                     "assigned_analyst_id) VALUES (?, ?, 'Malware Infection', ?, ?, ?, ?)",
                     [(f"Incident {i}", f"Description of incident {i} " * 5, SEVERITIES[i % 4],
                       (i % N_USERS) + 1, (i % ASSETS_WITH_INCIDENTS) + 1, 2 + (i % 50) * 3)
                      for i in range(1, N_INCIDENTS + 1)])
    conn.commit()
    conn.close()


def admin_headers(app):
    from common import generate_token
    with app.app_context():
        return {"Authorization": "Bearer " + generate_token({"user_id": 1, "role": "Security Administrator"})}


def run_profiles(service, label, app, workload, line_targets, out_dir, repeats=5):
    """workload(client, headers) performs the fixed set of requests once."""
    os.makedirs(out_dir, exist_ok=True)
    client = app.test_client()
    headers = admin_headers(app)
    run = lambda: workload(client, headers)  # noqa: E731
    run()  # warm-up (imports, first connection, Flask caches)

    # 1) wall-clock timing: median of `repeats` runs
    timings = []
    for _ in range(repeats):
        start = time.perf_counter()
        run()
        timings.append(time.perf_counter() - start)

    # 2) cProfile: functions with the highest cumulative and internal time
    profiler = cProfile.Profile()
    profiler.runcall(run)
    profiler.dump_stats(os.path.join(out_dir, "cprofile.prof"))
    stream = io.StringIO()
    stats = pstats.Stats(profiler, stream=stream)
    stats.strip_dirs().sort_stats("cumulative").print_stats(25)
    stream.write("\n\n==== sorted by internal time (tottime) ====\n")
    stats.sort_stats("tottime").print_stats(15)
    total_calls, total_time = stats.total_calls, stats.total_tt
    _write(out_dir, "cprofile.txt", stream.getvalue())

    # 3) line_profiler: time per line inside the selected service functions
    lp = LineProfiler(*line_targets)
    lp.runcall(run)
    stream = io.StringIO()
    lp.print_stats(stream=stream, output_unit=1e-3, stripzeros=True)
    _write(out_dir, "line_profile.txt", stream.getvalue())

    # 4) memory: peak process memory (memory_profiler), peak Python allocations (tracemalloc),
    #    and line-by-line memory increments in the selected functions
    peak_rss = memory_usage((run, (), {}), interval=0.005, max_usage=True)
    tracemalloc.start()
    run()
    _, peak_alloc = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    mem = MemoryLineProfiler()
    for f in line_targets:
        mem.add_function(f)
    mem.enable_by_count()
    try:
        run()
    finally:
        mem.disable_by_count()
    stream = io.StringIO()
    show_results(mem, stream=stream)
    _write(out_dir, "memory_profile.txt", stream.getvalue())

    summary = {
        "service": service, "label": label,
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "processor": platform.processor() or platform.machine()},
        "workload": {"users": N_USERS, "assets": N_ASSETS, "incidents": N_INCIDENTS,
                     "description": workload.__doc__.strip()},
        "wall_time_ms": {"median": round(statistics.median(timings) * 1000, 2),
                         "min": round(min(timings) * 1000, 2), "max": round(max(timings) * 1000, 2),
                         "runs": repeats},
        "cprofile": {"function_calls": total_calls, "total_time_ms": round(total_time * 1000, 2)},
        "memory": {"peak_rss_mib": round(peak_rss, 2), "peak_python_alloc_mib": round(peak_alloc / 2 ** 20, 2)},
    }
    _write(out_dir, "summary.json", json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return summary


def compare(results_dir):
    """Print a before/after table if both runs exist."""
    paths = {k: os.path.join(results_dir, k, "summary.json") for k in ("before", "after")}
    if not all(os.path.exists(p) for p in paths.values()):
        return
    b, a = (json.load(open(paths[k])) for k in ("before", "after"))
    rows = [("Median wall time (ms)", b["wall_time_ms"]["median"], a["wall_time_ms"]["median"]),
            ("cProfile function calls", b["cprofile"]["function_calls"], a["cprofile"]["function_calls"]),
            ("cProfile total time (ms)", b["cprofile"]["total_time_ms"], a["cprofile"]["total_time_ms"]),
            ("Peak Python allocations (MiB)", b["memory"]["peak_python_alloc_mib"],
             a["memory"]["peak_python_alloc_mib"]),
            ("Peak process RSS (MiB)", b["memory"]["peak_rss_mib"], a["memory"]["peak_rss_mib"])]
    lines = [f"Before/after comparison - {b['service']}", f"{'Metric':32}{'Before':>12}{'After':>12}{'Change':>10}"]
    for name, x, y in rows:
        change = f"{(y - x) / x * 100:+.1f}%" if x else "-"
        lines.append(f"{name:32}{x:>12}{y:>12}{change:>10}")
    text = "\n".join(lines)
    _write(results_dir, "comparison.txt", text + "\n")
    print("\n" + text)


def _write(folder, name, text):
    with open(os.path.join(folder, name), "w") as f:
        f.write(text)


def cleanup():
    shutil.rmtree(_TMP, ignore_errors=True)
