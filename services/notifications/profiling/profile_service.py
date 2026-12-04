# Profiling - Service 8: Notification and Alert Management
# Omar Obeid
#   python profiling/profile_service.py --label before|after      (from services/notifications;  make profile)
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))

import profiling_support as ps  # noqa: E402  (sets up the throw-away database first)

ps.build_database()

import database  # noqa: E402
import notifications_service  # noqa: E402
from models import Notification  # noqa: E402
from service_app import create_app  # noqa: E402

N_NOTIFICATIONS = 10000


def add_notifications():
    """10,000 notifications for the 2,000 users; every type/severity combination has 500 records."""
    conn = database.connect_to_db()
    conn.executemany("INSERT INTO notifications (user_id, title, message, notification_type, severity_level, status) "
                     "VALUES (?, ?, ?, ?, ?, ?)",
                     [((i % ps.N_USERS) + 1, f"Notification {i}", f"Message body of notification {i} " * 3,
                       Notification.TYPES[i % 5], ps.SEVERITIES[(i // 5) % 4], ("Unread", "Read")[i % 2])
                      for i in range(1, N_NOTIFICATIONS + 1)])
    conn.commit()
    conn.close()


add_notifications()


def workload(client, headers):
    """40 x GET /notifications/search?type=..&severity=.. (500 hits each) + 100 x GET /notifications/user/<id>, as admin"""
    for _ in range(2):
        for notification_type in Notification.TYPES:
            for severity in ps.SEVERITIES:
                r = client.get(f"/notifications/search?type={notification_type}&severity={severity}", headers=headers)
                assert r.status_code == 200
    for user_id in range(1, 101):
        assert client.get(f"/notifications/user/{user_id}", headers=headers).status_code == 200


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="after", choices=["before", "after"])
    label = parser.parse_args().label
    results = os.path.join(HERE, "results")
    ps.run_profiles("Notification and Alert Management", label, create_app(), workload,
                    [notifications_service.search_notifications.__wrapped__, notifications_service._present,
                     notifications_service.notifications.filter.__func__],
                    os.path.join(results, label))
    ps.compare(results)
    ps.cleanup()
