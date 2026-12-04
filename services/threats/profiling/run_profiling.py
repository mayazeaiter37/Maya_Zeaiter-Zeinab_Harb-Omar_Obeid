# Requirement 4 - Profiling and optimization of the Threat Intelligence Service (Service 4)
# Zeinab Harb
#
#   python profiling/run_profiling.py          (from services/threats; coverage runs through "make profile")
# 1. builds a large throwaway database (20,000 threat indicators)
# 2. cProfile of a realistic request workload (CRUD, search, feed sync of 2,000 indicators)
# 3. line_profiler of the feed import code
# 4. memory_profiler of the feed import
# 5. before/after numbers of the optimization (feed import: one transaction + in-memory duplicate set
#    instead of one duplicate query + connection + commit per indicator)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))

from zh_profiling import (banner, end_sections, build_large_db, copy_db, count_queries, make_api, peak_memory_mb,  # noqa: E402
                          print_table, run_cprofile, run_line_profiler, run_memory_profiler, timed, use_db)

RESULTS = os.path.join(HERE, "results")
os.makedirs(RESULTS, exist_ok=True)
TAG = "Zeinab Harb - Threat Intelligence - Req 4 Profiling"
FEED_SIZE = 2000

banner(f"{TAG} - building the workload database")
base_db = build_large_db()
use_db(copy_db(base_db))
import mock_feed  # noqa: E402
import threat_feed  # noqa: E402
import threats_service  # noqa: E402
from models import ThreatRepository  # noqa: E402

# the feed is served in-process by the mock feed app (no network, same JSON as the real container)
feed_client = mock_feed.app.test_client()


class _Response:
    def __init__(self, r):
        self.status_code, self._r = r.status_code, r

    def json(self):
        return self._r.get_json()


threat_feed.requests.get = lambda url, timeout=None, headers=None: _Response(feed_client.get(url.split("mock-feed", 1)[1]))
os.environ["THREAT_FEEDS"] = f"large=http://mock-feed/feed/large?n={FEED_SIZE},mock=http://mock-feed/feed"
api = make_api([threats_service.threats_bp])
print("Rows: 20,000 synthetic threat indicators + seed data; feed batch: 2,000 indicators")

NEW = {"threat_type": "Domain", "threat_value": "profiling-{}.example.com", "description": "workload",
       "severity_level": "Medium", "source": "Profiling"}


def workload():
    for i in range(3):
        api("get", "/threats", "analyst")
        api("get", "/threats/search?severity=Critical", "analyst")
        api("get", "/threats/search?value=172.16", "auditor")
        api("get", "/threats/1", "analyst")
        api("post", "/threats", json={**NEW, "threat_value": NEW["threat_value"].format(i)})
        api("put", "/threats/2", json={"severity_level": "High"})
    api("post", "/threats/feed/sync", json={"feed": "large"})


# ---------------------------------------------------------------- Sprint-I-style import, kept to measure "before"
def import_one_by_one(indicators, feed_name="large"):
    """Same result as threat_feed.store(), written the straightforward way with the Sprint I repository:
    for every indicator a duplicate query (full scan: COLLATE NOCASE cannot use the UNIQUE index),
    then an insert or update, each on its own connection with its own commit."""
    repo = ThreatRepository()
    added = enriched = 0
    for ind in indicators:
        existing = repo.find_duplicate(ind["threat_type"], ind["threat_value"])
        if existing:
            if threat_feed.SEVERITY_RANK[ind["severity_level"]] > threat_feed.SEVERITY_RANK[existing.severity_level]:
                repo.update(existing.threat_id, {"severity_level": ind["severity_level"]})
            enriched += 1
            threat_id = existing.threat_id
        else:
            threat_id = repo.insert({"threat_type": ind["threat_type"], "threat_value": ind["threat_value"],
                                     "description": ind["description"], "severity_level": ind["severity_level"],
                                     "source": f"Feed: {feed_name}"}).threat_id
            added += 1
        repo._execute("INSERT INTO threat_enrichments (threat_id, feed_name, confidence, tags) VALUES (?, ?, ?, ?) "
                      "ON CONFLICT(threat_id, feed_name) DO UPDATE SET confidence = excluded.confidence",
                      (threat_id, feed_name, ind["confidence"], ind["tags"]))
    return added, enriched


def load_indicators():
    items = threat_feed.fetch(f"http://mock-feed/feed/large?n={FEED_SIZE}", 5)
    return [threat_feed.normalize(item, "large")[0] for item in items]


def import_batched(indicators):
    import time
    _, added, enriched = threat_feed.store(indicators, "large", "http://mock-feed/feed/large", len(indicators), [],
                                           time.perf_counter(), 1)
    return len(added), len(enriched)


# ---------------------------------------------------------------- 1. cProfile
banner(f"{TAG} - cProfile (workload: 18 CRUD/search requests + 1 feed sync, top 15 by cumulative time)")
run_cprofile(workload, os.path.join(RESULTS, "cprofile_threats.txt"))

# ---------------------------------------------------------------- 2. line_profiler
use_db(copy_db(base_db))
run_line_profiler([threat_feed.sync, threat_feed.store], lambda: threat_feed.sync("large", 1),
                  os.path.join(RESULTS, "line_profiler_threats.txt"), TAG)

# ---------------------------------------------------------------- 3. memory_profiler
banner(f"{TAG} - memory_profiler (threat_feed.sync, 2,000 indicators)")
use_db(copy_db(base_db))
run_memory_profiler(threat_feed.sync, lambda: threat_feed.sync("large", 1),
                    os.path.join(RESULTS, "memory_profiler_threats.txt"))

# ---------------------------------------------------------------- 4. optimization before / after
banner(f"{TAG} - optimization: feed import in one transaction with an in-memory duplicate set")
indicators = load_indicators()
results, rows = {}, []
for label, func in [("before (one query + connection + commit per indicator)", import_one_by_one),
                    ("after (single transaction, one SELECT for duplicates)", import_batched)]:
    use_db(copy_db(base_db))
    t, results[label] = timed(func, indicators, repeat=1)
    use_db(copy_db(base_db))
    q = count_queries(func, indicators)
    use_db(copy_db(base_db))
    m = peak_memory_mb(lambda: func(indicators))
    rows.append([label, t["best_ms"], q["statements"], q["commits"], q["connections"], m, results[label]])
before, after = rows[0][1], rows[1][1]
assert results[rows[0][0]] == results[rows[1][0]], "both versions must add/enrich the same indicators"
print(f"Importing {FEED_SIZE} feed indicators into a database with 20,000 threats (same result both times).\n")
print_table(rows, ["Version", "Time (ms)", "SQL statements", "Commits", "Connections", "Peak memory (MB)",
                   "(added, enriched)"])
print(f"\nSpeed-up: x{before / max(after, 0.01):.1f}")
with open(os.path.join(RESULTS, "optimization_threats.txt"), "w") as f:
    for r in rows:
        f.write("\t".join(str(x) for x in r) + "\n")
print(f"\nResults saved in {RESULTS}")
end_sections()
