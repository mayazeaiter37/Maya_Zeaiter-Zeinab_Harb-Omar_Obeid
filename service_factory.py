# Builds a Flask app for ONE service (or for all of them), used by every service folder and its container.
# Sprint II shared setup - Maya Zeaiter
#
# Usage in services/<name>/service_app.py:
#     from service_factory import create_service_app
#     from users_service import users_bp
#     app = create_service_app("Users and Identity Management", [users_bp], developer="Maya Zeaiter")
import logging

from flask import Flask, g, jsonify
from flask_cors import CORS

from common import register_error_handlers
from config import load_config
from database import init_db
from rate_limit import register_rate_limit_headers


def apply_config(app, cfg):
    app.config.update(
        APP_ENV=cfg.app_env,
        SECRET_KEY=cfg.secret_key,
        SIGNING_KEYS=cfg.signing_keys,
        TOKEN_MAX_AGE_SECONDS=cfg.token_max_age,
        RATE_LIMIT_ENABLED=cfg.rate_limit_enabled,
        LOGIN_RATE_LIMIT=cfg.login_rate_limit,
        REGISTER_RATE_LIMIT=cfg.register_rate_limit,
        MFA_RATE_LIMIT=cfg.mfa_rate_limit,
        INCIDENT_CREATE_RATE_LIMIT=cfg.incident_create_rate_limit,
        MFA_ISSUER=cfg.mfa_issuer,
        MFA_ENFORCE_ADMIN=cfg.mfa_enforce_admin,
        ENABLE_FAULT_INJECTION=cfg.fault_injection,
    )


def create_service_app(service_name, blueprints, developer="Maya Zeaiter", overrides=None, init_database=True):
    cfg = load_config()
    app = Flask(service_name)
    apply_config(app, cfg)
    if overrides:
        app.config.update(overrides)
    app.json.sort_keys = False
    CORS(app)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s] %(message)s")

    for bp in blueprints:
        app.register_blueprint(bp)

    @app.before_request
    def _name_the_developer():
        # (Zeinab Harb) registered before the error handlers' fault-injection hook, so errors raised before a
        # blueprint runs (unknown route, injected 500/503) also name this service's developer
        g.developer = developer

    register_error_handlers(app)
    register_rate_limit_headers(app)

    if cfg.secret_key_generated:
        app.logger.warning("SECRET_KEY not configured: using a random key for this run (%s only)", cfg.app_env)
    if init_database:
        try:
            init_db()
        except Exception as e:  # the service still starts; requests answer 503 until the DB is reachable
            app.logger.error("Database not reachable at start-up: %s", e)

    @app.route("/", methods=["GET"])
    def service_info():
        return jsonify({"status": "success", "message": f"{service_name} service is running",
                        "developer": developer, "environment": cfg.app_env})

    return app
