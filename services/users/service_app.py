# Runs the Users and Identity Management Service on its own (Sprint II)
# Maya Zeaiter
#   local:  python service_app.py            (port from SERVICE_PORT, default 5000)
#   Docker: gunicorn service_app:app          (see Dockerfile)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("PROJECT_ROOT", os.path.abspath(os.path.join(HERE, "..", "..")))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from service_factory import create_service_app  # noqa: E402
from users_service import users_bp  # noqa: E402

SERVICE_NAME = "Users and Identity Management"


def create_app(overrides=None):
    return create_service_app(SERVICE_NAME, [users_bp], developer="Maya Zeaiter", overrides=overrides)


app = create_app()

if __name__ == "__main__":
    app.run(host=os.environ.get("SERVICE_HOST", "127.0.0.1"), port=int(os.environ.get("SERVICE_PORT", "5000")))
