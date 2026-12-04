# pytest configuration for the Security Audit Logging Service tests
# Zeinab Harb (same shared fixtures as every Sprint II service: testing_support.py)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "..", "..")))  # project root
sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..")))  # service folder (service_app.py)

from testing_support import db, db_path, template_db  # noqa: E402,F401  (pytest fixtures)
