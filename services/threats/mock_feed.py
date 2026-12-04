# Mock external threat-intelligence feed used to demonstrate and test the feed integration (Service 4)
# Zeinab Harb
#
# Runs as its own container (mock-feed, port 5199). It answers like a typical public feed:
#   GET /feed           indicators in the feed's own vocabulary (types like "ipv4"/"sha256", 0-100 scores)
#   GET /feed/slow      answers only after MOCK_FEED_DELAY seconds (default 10) -> client timeout
#   GET /feed/broken    HTTP 500                                                 -> upstream failure
#   GET /feed/invalid   not JSON                                                 -> bad payload
#   GET /feed/large?n=  n generated indicators (used by the profiling workload)
import os
import time
from datetime import datetime, timezone

from flask import Flask, jsonify, request

app = Flask("mock-threat-feed")

INDICATORS = [
    # already in our database (seed) -> enriched; the feed rates it Critical, so its severity is raised
    {"id": "MTF-1001", "type": "ipv4", "indicator": "203.0.113.45", "score": 95, "confidence": 90,
     "tags": ["ssh-bruteforce", "botnet"], "first_seen": "2026-09-01", "last_seen": "2026-12-01"},
    {"id": "MTF-1002", "type": "domain", "indicator": "SECURE-LOGIN-PAYPA1.COM", "severity": "high", "confidence": 85,
     "tags": ["phishing"], "first_seen": "2026-08-15", "last_seen": "2026-11-30"},
    # new indicators -> added with source "Feed: <name>"
    {"id": "MTF-1003", "type": "ipv4", "indicator": "192.0.2.200", "score": 72, "confidence": 70,
     "tags": ["scanner"], "first_seen": "2026-11-20", "last_seen": "2026-12-02",
     "description": "Mass port scanning against exposed RDP services"},
    {"id": "MTF-1004", "type": "domain", "indicator": "update-microsoft-security.net", "score": 88, "confidence": 80,
     "tags": ["malware-distribution"], "first_seen": "2026-11-28", "last_seen": "2026-12-03"},
    {"id": "MTF-1005", "type": "sha256",
     "indicator": "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08", "score": 91,
     "confidence": 95, "tags": ["ransomware", "lockbit"], "first_seen": "2026-11-10", "last_seen": "2026-12-03"},
    {"id": "MTF-1006", "type": "malware", "indicator": "Ransom.LockBit.v3", "severity": "critical",
     "confidence": 90, "tags": ["ransomware"]},
    {"id": "MTF-1007", "type": "ipv6", "indicator": "2001:DB8:0:0::BAD", "score": 35, "confidence": 40,
     "tags": ["tor-exit"]},
    # invalid items -> rejected with a reason, the rest of the batch is still imported
    {"id": "MTF-1008", "type": "ipv4", "indicator": "999.10.10.10", "score": 80},
    {"id": "MTF-1009", "type": "url", "indicator": "http://bad.example/x", "score": 60},
    {"id": "MTF-1010", "type": "md5", "indicator": "not-a-hash", "score": 50},
    {"id": "MTF-1011", "type": "domain", "indicator": "update-microsoft-security.net", "score": 88},
]


def envelope(items):
    return jsonify({"feed": "MockThreatFeed", "generated_at": datetime.now(timezone.utc).isoformat(),
                    "count": len(items), "indicators": items})


@app.route("/feed")
def feed():
    return envelope(INDICATORS)


@app.route("/feed/slow")
def slow_feed():
    time.sleep(float(os.environ.get("MOCK_FEED_DELAY", "10")))
    return envelope(INDICATORS)


@app.route("/feed/broken")
def broken_feed():
    return jsonify({"error": "upstream database unavailable"}), 500


@app.route("/feed/invalid")
def invalid_feed():
    return "<html>Service temporarily unavailable</html>", 200, {"Content-Type": "text/html"}


@app.route("/feed/large")
def large_feed():
    n = min(max(request.args.get("n", 1000, type=int), 1), 50000)
    items = [{"id": f"GEN-{i}", "type": "ipv4", "indicator": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}",
              "score": i % 100, "confidence": 50, "tags": ["generated"]} for i in range(n)]
    return envelope(items)


@app.route("/")
def health():
    return jsonify({"status": "success", "message": "Mock threat feed is running", "developer": "Zeinab Harb"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5199)))
