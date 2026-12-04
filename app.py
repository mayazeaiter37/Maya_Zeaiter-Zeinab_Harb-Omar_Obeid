#!/usr/bin/python
# Security Incident Detection and Response Management System - Flask backend
# Services 1-3 (Users and Identity, Asset Management, Incident Management): Maya Zeaiter
# Services 4-6 (Threat Intelligence, Security Audit Logging, Security Reports): Zeinab Harb
# Services 7-9 (Vulnerability Management, Notifications and Alerts, Security Playbooks): Omar Obeid
#
# Sprint II: this file still runs every service in one process (python app.py -> port 5050).
# Each service can also run alone from services/<name>/ (its own Makefile, Dockerfile and port).
from assets_service import assets_bp
from incidents_service import incidents_bp
from logs_service import logs_bp
from notifications_service import notifications_bp
from playbooks_service import playbooks_bp
from reports_service import reports_bp
from service_factory import create_service_app
from threats_service import threats_bp
from users_service import users_bp
from vulnerabilities_service import vulnerabilities_bp

ALL_BLUEPRINTS = [
    users_bp, assets_bp, incidents_bp,  # Maya Zeaiter
    threats_bp, logs_bp, reports_bp,  # Zeinab Harb
    vulnerabilities_bp, notifications_bp, playbooks_bp,  # Omar Obeid
]


# Maya Zeaiter
def create_app():
    return create_service_app("Security Incident Response backend", ALL_BLUEPRINTS)


app = create_app()

if __name__ == "__main__":
    app.run(debug=app.config["APP_ENV"] == "development", port=5050)  # 5000 is taken by macOS AirPlay Receiver
