# Profiling - Service 1: Users and Identity Management
# Maya Zeaiter
#   python profiling/profile_service.py --label before|after      (from services/users;  make profile)
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))

import profiling_support as ps  # noqa: E402  (sets up the throw-away database first)

ps.build_database()

import models  # noqa: E402
import users_service  # noqa: E402
from service_app import create_app  # noqa: E402


def workload(client, headers):
    """20 x GET /users (2000 users each) + 200 x GET /users/<username>, as a Security Administrator"""
    for _ in range(20):
        assert client.get("/users", headers=headers).status_code == 200
    for i in range(2, 202):
        assert client.get(f"/users/user_{i}", headers=headers).status_code == 200


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="after", choices=["before", "after"])
    label = parser.parse_args().label
    results = os.path.join(HERE, "results")
    ps.run_profiles("Users and Identity Management", label, create_app(), workload,
                    [users_service.get_all_users.__wrapped__, models.User.to_dict, models.BaseRepository.get_all],
                    os.path.join(results, label))
    ps.compare(results)
    ps.cleanup()
