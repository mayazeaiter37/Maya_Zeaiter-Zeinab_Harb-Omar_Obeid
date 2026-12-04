# Profiling - Service 3: Incident Management
# Maya Zeaiter
#   python profiling/profile_service.py --label before|after      (from services/incidents;  make profile)
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))

import profiling_support as ps  # noqa: E402  (sets up the throw-away database first)

ps.build_database()

import incidents_service  # noqa: E402
from service_app import create_app  # noqa: E402


def workload(client, headers):
    """5 x GET /incidents (5000 incidents, each with reporter and assigned analyst usernames)"""
    for _ in range(5):
        assert client.get("/incidents", headers=headers).status_code == 200


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="after", choices=["before", "after"])
    label = parser.parse_args().label
    results = os.path.join(HERE, "results")
    targets = [incidents_service.get_all_incidents.__wrapped__, incidents_service._present]
    if hasattr(incidents_service, "_username"):
        targets.append(incidents_service._username)
    ps.run_profiles("Incident Management", label, create_app(), workload, targets, os.path.join(results, label),
                    repeats=3)
    ps.compare(results)
    ps.cleanup()
