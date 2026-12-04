# Profiling - Service 2: Asset Management
# Maya Zeaiter
#   python profiling/profile_service.py --label before|after      (from services/assets;  make profile)
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..")))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))

import profiling_support as ps  # noqa: E402  (sets up the throw-away database first)

ps.build_database()

import assets_service  # noqa: E402
import models  # noqa: E402
from service_app import create_app  # noqa: E402


def workload(client, headers):
    """4 x GET /assets/<id> for the 50 assets that have 100 related incidents each (200 requests)"""
    for _ in range(4):
        for asset_id in range(1, ps.ASSETS_WITH_INCIDENTS + 1):
            assert client.get(f"/assets/{asset_id}", headers=headers).status_code == 200


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="after", choices=["before", "after"])
    label = parser.parse_args().label
    results = os.path.join(HERE, "results")
    targets = [assets_service.get_asset.__wrapped__, assets_service._with_relations, models.BaseRepository.search]
    if hasattr(assets_service.incidents, "summaries_for_asset"):
        targets.append(type(assets_service.incidents).summaries_for_asset)
    ps.run_profiles("Asset Management", label, create_app(), workload, targets, os.path.join(results, label))
    ps.compare(results)
    ps.cleanup()
