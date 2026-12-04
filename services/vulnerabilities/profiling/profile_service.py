# Profiling - Service 7: Vulnerability Management
# Omar Obeid
#   python profiling/profile_service.py --label before|after      (from services/vulnerabilities;  make profile)
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))

import profiling_support as ps  # noqa: E402  (sets up the throw-away database first)

ps.build_database()

import database  # noqa: E402
import vulnerabilities_service  # noqa: E402
from service_app import create_app  # noqa: E402

N_VULNERABILITIES = 5000
STATUSES = ["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]
SCORES = {"Low": 2.5, "Medium": 5.5, "High": 7.5, "Critical": 9.8}


def add_vulnerabilities():
    """5,000 vulnerabilities spread over the 1,000 assets; every severity/status combination appears."""
    conn = database.connect_to_db()
    conn.executemany("INSERT INTO vulnerabilities (title, description, cve_identifier, cvss_score, severity_level, "
                     "affected_asset_id, discovery_source, status) VALUES (?, ?, ?, ?, ?, ?, 'Nessus scan', ?)",
                     [(f"Vulnerability {i}", f"Description of vulnerability {i} " * 3, f"CVE-2024-{10000 + i}",
                       SCORES[ps.SEVERITIES[i % 4]], ps.SEVERITIES[i % 4], (i % ps.N_ASSETS) + 1, STATUSES[i % 5])
                      for i in range(1, N_VULNERABILITIES + 1)])
    conn.commit()
    conn.close()


add_vulnerabilities()


def workload(client, headers):
    """5 x GET /vulnerabilities (5000 records) + 40 x GET /vulnerabilities/search (severity x status, 250 hits each)"""
    for _ in range(5):
        assert client.get("/vulnerabilities", headers=headers).status_code == 200
    for _ in range(2):
        for severity in ps.SEVERITIES:
            for status in STATUSES:
                r = client.get(f"/vulnerabilities/search?severity={severity}&status={status}", headers=headers)
                assert r.status_code == 200


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="after", choices=["before", "after"])
    label = parser.parse_args().label
    results = os.path.join(HERE, "results")
    ps.run_profiles("Vulnerability Management", label, create_app(), workload,
                    [vulnerabilities_service.search_vulnerabilities.__wrapped__,
                     vulnerabilities_service.get_all_vulnerabilities.__wrapped__,
                     vulnerabilities_service._present],
                    os.path.join(results, label))
    ps.compare(results)
    ps.cleanup()
