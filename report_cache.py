# In-memory cache for /reports/* responses (Sprint II enhancement, Service 6)
# Zeinab Harb
#
# A report is cached together with the data versions of the tables it reads (see data_versions and its
# triggers in schema.sql). On every request one cheap query reads the current versions:
#   - same versions and not older than the TTL -> HIT (the stored report is returned, no aggregation queries)
#   - a version changed (insert/update/delete)  -> the entry is invalidated and the report is rebuilt (MISS)
#   - no entry / expired                        -> MISS
# Because the versions live in the shared database, a change made by another service container also
# invalidates the cache. Configuration: REPORT_CACHE_ENABLED (true/false), REPORT_CACHE_TTL_SECONDS (300).
import os
import threading
import time

from database import connect_to_db


def _env_bool(name, default):
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on", "enabled")


class ReportCache:
    def __init__(self, ttl_seconds=None, enabled=None):
        self.ttl = float(ttl_seconds if ttl_seconds is not None else os.environ.get("REPORT_CACHE_TTL_SECONDS", 300))
        self.enabled = enabled if enabled is not None else _env_bool("REPORT_CACHE_ENABLED", True)
        self._entries = {}
        self._lock = threading.Lock()
        self.reset_stats()

    def reset_stats(self):
        self.hits = self.misses = self.invalidations = 0
        self.time_saved_ms = 0.0

    @staticmethod
    def current_versions(tables):
        conn = connect_to_db()
        try:
            placeholders = ", ".join("?" for _ in tables)
            rows = conn.execute(f"SELECT table_name, version FROM data_versions WHERE table_name IN ({placeholders})",
                                tuple(tables)).fetchall()
        finally:
            conn.close()
        return tuple(sorted((r[0], r[1]) for r in rows))

    def get_or_build(self, key, tables, builder, refresh=False):
        """Return (data, info). info = {status: HIT|MISS|BYPASS, age_seconds, build_time_ms, ...}.
        refresh=True rebuilds the report even if a valid entry exists."""
        if not self.enabled:
            started = time.perf_counter()
            data = builder()
            return data, {"status": "BYPASS", "build_time_ms": round((time.perf_counter() - started) * 1000, 2)}

        versions = self.current_versions(tables)
        now = time.time()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and refresh:
                del self._entries[key]
                entry, reason = None, "refresh requested"
            elif entry is not None:
                if entry["versions"] != versions:
                    self.invalidations += 1
                    del self._entries[key]
                    entry, reason = None, "data changed"
                elif now - entry["created"] > self.ttl:
                    del self._entries[key]
                    entry, reason = None, "expired"
            else:
                reason = "not cached yet"
            if entry is not None:
                self.hits += 1
                self.time_saved_ms += entry["build_time_ms"]
                return entry["data"], {"status": "HIT", "age_seconds": round(now - entry["created"], 1),
                                       "build_time_ms": entry["build_time_ms"],
                                       "time_saved_ms": entry["build_time_ms"]}

        started = time.perf_counter()
        data = builder()
        build_ms = round((time.perf_counter() - started) * 1000, 2)
        with self._lock:
            self.misses += 1
            self._entries[key] = {"data": data, "versions": versions, "created": time.time(),
                                  "build_time_ms": build_ms}
        return data, {"status": "MISS", "reason": reason, "age_seconds": 0, "build_time_ms": build_ms}

    def clear(self):
        with self._lock:
            removed = len(self._entries)
            self._entries.clear()
        return removed

    def stats(self):
        with self._lock:
            entries = {k: {"age_seconds": round(time.time() - v["created"], 1), "build_time_ms": v["build_time_ms"]}
                       for k, v in self._entries.items()}
        total = self.hits + self.misses
        return {"enabled": self.enabled, "ttl_seconds": self.ttl, "hits": self.hits, "misses": self.misses,
                "invalidations": self.invalidations,
                "hit_ratio": round(self.hits / total, 3) if total else None,
                "time_saved_ms": round(self.time_saved_ms, 2), "cached_reports": entries}


report_cache = ReportCache()
