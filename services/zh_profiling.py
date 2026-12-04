# Shared profiling helpers for Services 4-6 (Requirement 4: profiling and optimization)
# Zeinab Harb
#
# Builds a large throwaway database (schema.sql + seed.py + bulk synthetic rows) so that the profilers
# measure realistic work. The real security_system.db is never touched.
import cProfile
import io
import os
import pstats
import random
import shutil
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timedelta

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SERVICES = os.path.dirname(os.path.abspath(__file__))
for p in (ROOT, SERVICES):
    if p not in sys.path:
        sys.path.insert(0, p)
# throw-away database and test configuration, set before database.py / config.py are imported
os.environ["APP_ENV"] = "testing"
os.environ["SECURITY_DB_PATH"] = os.path.join(tempfile.mkdtemp(prefix="zh_profile_"), "unused.db")

import database  # noqa: E402

LOG_ACTIONS = ["LOGIN_SUCCESS", "LOGIN_FAILED", "UNAUTHORIZED_ACCESS", "THREAT_CREATED", "INCIDENT_UPDATED",
               "ASSET_UPDATED", "LOG_DELETED", "USER_CREATED"]
LOG_SEVERITIES = ["Information", "Warning", "Error", "Critical"]
SERVICES_LIST = ["Users and Identity Management", "Asset Management", "Incident Management", "Threat Intelligence",
                 "Security Audit Logging", "Security Reports", "Vulnerability Management"]
SEVERITIES = ["Low", "Medium", "High", "Critical"]
# realistic skew: most records are routine, few are critical
SEVERITY_WEIGHTS = [45, 35, 15, 5]
LOG_SEVERITY_WEIGHTS = [80, 15, 4, 1]
ACTION_WEIGHTS = [60, 8, 3, 4, 10, 8, 1, 6]

DEFAULT_SIZES = {"users": 200, "threats": 20000, "logs": 100000, "incidents": 20000, "vulnerabilities": 20000}


_PAUSE = {"open": False}


def _wait_for_screenshot():
    """When PAUSE_DIR is set (evidence runs), each section waits until its screenshot was taken."""
    pause_dir = os.environ.get("PAUSE_DIR")
    if not pause_dir or not _PAUSE["open"]:
        return
    with open(os.path.join(pause_dir, "waiting"), "w") as f:
        f.write("profiling section")
    for _ in range(900):
        if os.path.exists(os.path.join(pause_dir, "next")):
            break
        time.sleep(1)
    for name in ("next", "waiting"):
        try:
            os.remove(os.path.join(pause_dir, name))
        except OSError:
            pass


def banner(title):
    _wait_for_screenshot()
    _PAUSE["open"] = True
    line = "=" * 78
    if os.environ.get("PAUSE_DIR"):
        print("\033[2J\033[H", end="")  # clear the screen: one section per screenshot
    print(f"{line}\n{title}\n{line}", flush=True)


def end_sections():
    _wait_for_screenshot()
    _PAUSE["open"] = False


def build_large_db(sizes=None, seed_value=435, with_indexes=True):
    """Create a temporary database with the seed data plus many synthetic rows. Returns its path."""
    sizes = {**DEFAULT_SIZES, **(sizes or {})}
    rnd = random.Random(seed_value)
    path = os.path.join(tempfile.mkdtemp(prefix="zh_profile_"), "profile.db")
    database.DB_PATH = path
    import seed
    seed.DB_PATH = path
    seed.seed()
    conn = sqlite3.connect(path)
    if not with_indexes:
        for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'").fetchall():
            conn.execute(f"DROP INDEX {name}")
    start = datetime(2026, 1, 1)
    conn.executemany(
        "INSERT INTO users (full_name, username, email, password_hash, department, role) VALUES (?, ?, ?, 'x', ?, ?)",
        [(f"User {i}", f"user_{i}", f"user_{i}@company.com", "Ops",
          rnd.choice(["Security Analyst", "Regular User", "Auditor"])) for i in range(sizes["users"])])
    max_user = conn.execute("SELECT MAX(user_id) FROM users").fetchone()[0]
    conn.executemany(
        "INSERT INTO threats (threat_type, threat_value, description, severity_level, source, date_added) "
        "VALUES ('IP Address', ?, 'synthetic', ?, 'Synthetic', ?)",
        [(f"172.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", rnd.choices(SEVERITIES, SEVERITY_WEIGHTS)[0],
          (start + timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M:%S")) for i in range(sizes["threats"])])
    conn.executemany(
        "INSERT INTO logs (user_id, action_performed, description, severity_level, related_service, timestamp) "
        "VALUES (?, ?, 'synthetic activity', ?, ?, ?)",
        [(rnd.randint(1, max_user), rnd.choices(LOG_ACTIONS, ACTION_WEIGHTS)[0],
          rnd.choices(LOG_SEVERITIES, LOG_SEVERITY_WEIGHTS)[0], rnd.choice(SERVICES_LIST),
          (start + timedelta(seconds=30 * i)).strftime("%Y-%m-%d %H:%M:%S")) for i in range(sizes["logs"])])
    conn.executemany(
        "INSERT INTO incidents (title, description, category, severity, reporter_id, status, creation_date) "
        "VALUES ('Synthetic incident', 'x', 'Other', ?, 1, ?, ?)",
        [(rnd.choices(SEVERITIES, SEVERITY_WEIGHTS)[0],
          rnd.choices(["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"], [10, 10, 10, 30, 40])[0],
          (start + timedelta(minutes=5 * i)).strftime("%Y-%m-%d %H:%M:%S")) for i in range(sizes["incidents"])])
    conn.executemany(
        "INSERT INTO vulnerabilities (title, description, cve_identifier, cvss_score, severity_level, "
        "affected_asset_id, discovery_source, status) VALUES ('Synthetic', 'x', ?, ?, ?, ?, 'Scanner', ?)",
        [(f"CVE-2026-{10000 + i}", round(rnd.uniform(0, 10), 1), rnd.choices(SEVERITIES, SEVERITY_WEIGHTS)[0],
          rnd.randint(1, 6),
          rnd.choice(["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]))
         for i in range(sizes["vulnerabilities"])])
    conn.commit()
    conn.execute("ANALYZE")
    conn.close()
    return path


def use_db(path):
    database.DB_PATH = path
    os.environ["SECURITY_DB_PATH"] = path


def copy_db(path):
    new = os.path.join(tempfile.mkdtemp(prefix="zh_profile_"), "copy.db")
    shutil.copy(path, new)
    return new


def make_api(blueprints):
    """Flask test app for the given blueprints + admin/auditor/analyst tokens."""
    from common import generate_token
    from service_factory import create_service_app
    app = create_service_app("profiling", blueprints, developer="Zeinab Harb", init_database=False,
                             overrides={"RATE_LIMIT_ENABLED": False, "MFA_ENFORCE_ADMIN": False})
    client = app.test_client()
    conn = sqlite3.connect(database.DB_PATH)
    tokens = {}
    with app.app_context():
        for role, username in [("admin", "admin_maya"), ("auditor", "auditor_sara"), ("analyst", "analyst_karim")]:
            uid, r = conn.execute("SELECT user_id, role FROM users WHERE username = ?", (username,)).fetchone()
            tokens[role] = generate_token({"user_id": uid, "role": r})
    conn.close()

    def call(method, url, role="admin", **kwargs):
        response = getattr(client, method)(url, headers={"Authorization": f"Bearer {tokens[role]}"}, **kwargs)
        assert response.status_code < 500, (url, response.status_code, response.get_data(as_text=True)[:200])
        return response
    return call


def timed(func, *args, repeat=5, **kwargs):
    """Best and average wall time of func in milliseconds (plus its last result)."""
    times, result = [], None
    for _ in range(repeat):
        t = time.perf_counter()
        result = func(*args, **kwargs)
        times.append((time.perf_counter() - t) * 1000)
    return {"best_ms": round(min(times), 2), "avg_ms": round(sum(times) / len(times), 2)}, result


def count_queries(func, *args, **kwargs):
    """Number of SQL statements, commits and connections func makes (sqlite3 trace callback)."""
    stats = {"connections": 0, "statements": 0, "commits": 0}
    real_connect = sqlite3.connect

    def tracing_connect(*a, **k):
        conn = real_connect(*a, **k)
        stats["connections"] += 1

        def trace(sql):
            word = sql.strip().split(" ", 1)[0].upper()
            if word == "COMMIT":
                stats["commits"] += 1
            elif word not in ("PRAGMA", "BEGIN"):
                stats["statements"] += 1
        conn.set_trace_callback(trace)
        return conn
    sqlite3.connect = tracing_connect
    try:
        func(*args, **kwargs)
    finally:
        sqlite3.connect = real_connect
    return stats


def run_cprofile(func, out_file, top=15):
    profiler = cProfile.Profile()
    profiler.enable()
    func()
    profiler.disable()
    buf = io.StringIO()
    stats = pstats.Stats(profiler, stream=buf).strip_dirs().sort_stats("cumulative")
    stats.print_stats(top)
    text = buf.getvalue()
    with open(out_file, "w") as f:
        f.write(text)
    print("\n".join(line for line in text.splitlines() if line.strip())[:6000])


def run_line_profiler(functions, call, out_file, tag="line_profiler"):
    """One section (and one screenshot) per profiled function."""
    try:
        from line_profiler import LineProfiler
    except ImportError:
        print("line_profiler is not installed (pip install line_profiler)")
        return
    texts = []
    for function in functions:
        banner(f"{tag} - line_profiler: {function.__qualname__}")
        lp = LineProfiler(function)
        lp.runcall(call)
        buf = io.StringIO()
        lp.print_stats(stream=buf, stripzeros=True)
        texts.append(buf.getvalue())
        print(buf.getvalue().replace("Timer unit: 1e-06 s", "Timer unit: 1e-06 s (microseconds)").strip())
    with open(out_file, "w") as f:
        f.write("\n".join(texts))


def run_memory_profiler(function, call, out_file):
    try:
        from memory_profiler import LineProfiler as MemoryLineProfiler, show_results
    except ImportError:
        print("memory_profiler is not installed (pip install memory_profiler)")
        return
    mp = MemoryLineProfiler(backend="psutil")
    mp.add_function(function)
    mp.enable_by_count()
    try:
        call()
    finally:
        mp.disable_by_count()
    buf = io.StringIO()
    show_results(mp, stream=buf, precision=2)
    with open(out_file, "w") as f:
        f.write(buf.getvalue())
    print(buf.getvalue())


def peak_memory_mb(call):
    """Peak Python memory (MB) allocated while the call runs (tracemalloc)."""
    import tracemalloc
    tracemalloc.start()
    try:
        call()
        return round(tracemalloc.get_traced_memory()[1] / 1e6, 2)
    finally:
        tracemalloc.stop()


def print_table(rows, headers):
    widths = [max(len(str(h)), *(len(str(r[i])) for r in rows)) for i, h in enumerate(headers)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*headers))
    print(fmt.format(*["-" * w for w in widths]))
    for r in rows:
        print(fmt.format(*[str(x) for x in r]))
