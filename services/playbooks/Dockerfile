# Docker image - Service 9: Security Playbook and Response Automation
# Omar Obeid
# Build from the PROJECT ROOT (the image needs the shared modules):
#   docker build -f services/playbooks/Dockerfile -t secir/playbooks-service:2.0.0 .
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    PROJECT_ROOT=/app \
    SECURITY_DB_PATH=/data/security_system.db
# No secrets here: SECRET_KEY and NOTIFY_PROVIDER_API_KEY arrive at run time as Docker secret files.

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY common.py config.py database.py models.py validators.py rate_limit.py service_factory.py notification_provider.py notifications_service.py incidents_service.py workflow_alerts.py recommendations.py playbooks_service.py schema.sql ./
COPY services/playbooks/service_app.py ./service_app.py

# Run as an unprivileged user; /data is the mount point of the persistent volume holding the database
RUN useradd --system --create-home --uid 10001 appuser && mkdir -p /data && chown appuser /data
USER appuser

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/', timeout=2)"
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", \
     "--access-logfile", "-", "service_app:app"]
