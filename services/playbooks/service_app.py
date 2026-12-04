# Runs the Security Playbook and Response Automation Service on its own (Sprint II)
# Omar Obeid
#   local:  python service_app.py            (port from SERVICE_PORT, default 5000)
#   Docker: gunicorn service_app:app          (see Dockerfile)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("PROJECT_ROOT", os.path.abspath(os.path.join(HERE, "..", "..")))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from service_factory import create_service_app  # noqa: E402
import workflow_alerts  # noqa: E402
from playbooks_service import playbooks_bp  # noqa: E402

SERVICE_NAME = "Security Playbook and Response Automation"


def create_app(overrides=None):
    app = create_service_app(SERVICE_NAME, [playbooks_bp], developer="Omar Obeid", overrides=overrides)
    workflow_alerts.start_background_scanner(app)  # Sprint II: only when WORKFLOW_ALERT_SCAN_INTERVAL_SECONDS > 0
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=os.environ.get("SERVICE_HOST", "127.0.0.1"), port=int(os.environ.get("SERVICE_PORT", "5000")))
