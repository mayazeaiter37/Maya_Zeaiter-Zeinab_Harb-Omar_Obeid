# Profiling - Service 9: Security Playbook and Response Automation
# Omar Obeid
#   python profiling/profile_service.py --label before|after      (from services/playbooks;  make profile)
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))

import profiling_support as ps  # noqa: E402  (sets up the throw-away database first)

ps.build_database()

import database  # noqa: E402
import playbooks_service  # noqa: E402
from service_app import create_app  # noqa: E402

N_PLAYBOOKS = 300
STEPS = 6
CATEGORIES = ["Malware Infection", "Unauthorized Access", "Phishing Attack", "Data Leakage"]


def add_playbooks():
    """300 playbooks with 6 response actions each (1,800 actions, mixed statuses)."""
    conn = database.connect_to_db()
    conn.executemany("INSERT INTO playbooks (playbook_name, description, incident_category, severity_level, "
                     "created_by) VALUES (?, ?, ?, ?, 1)",
                     [(f"Playbook {i}", f"Procedure {i} " * 5, CATEGORIES[i % 4], ps.SEVERITIES[i % 4])
                      for i in range(1, N_PLAYBOOKS + 1)])
    conn.executemany("INSERT INTO response_actions (playbook_id, action_description, step_number, status, "
                     "assigned_user_id) VALUES (?, ?, ?, ?, ?)",
                     [(p, f"Step {s} of playbook {p}", s, ("Completed", "In Progress", "Pending")[min(s - 1, 2)],
                       2 + (p % 50) * 3) for p in range(1, N_PLAYBOOKS + 1) for s in range(1, STEPS + 1)])
    conn.commit()
    conn.close()


add_playbooks()


def workload(client, headers):
    """5 x GET /playbooks (300 playbooks) + 300 x GET /playbooks/<id> (6 actions each), as admin"""
    for _ in range(5):
        assert client.get("/playbooks", headers=headers).status_code == 200
    for playbook_id in range(1, N_PLAYBOOKS + 1):
        assert client.get(f"/playbooks/{playbook_id}", headers=headers).status_code == 200


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="after", choices=["before", "after"])
    label = parser.parse_args().label
    results = os.path.join(HERE, "results")
    ps.run_profiles("Security Playbook and Response Automation", label, create_app(), workload,
                    [playbooks_service.get_playbook.__wrapped__, playbooks_service.get_all_playbooks.__wrapped__,
                     type(playbooks_service.playbooks).get_by_id, type(playbooks_service.playbooks).get_all],
                    os.path.join(results, label))
    ps.compare(results)
    ps.cleanup()
