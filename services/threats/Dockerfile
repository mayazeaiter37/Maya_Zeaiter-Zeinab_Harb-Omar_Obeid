# Docker image - Service 4: Threat Intelligence
# Zeinab Harb
# Build from the PROJECT ROOT (the image needs the shared modules):
#   docker build -f services/threats/Dockerfile -t secir/threats-service:2.0.0 .
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    PROJECT_ROOT=/app \
    SECURITY_DB_PATH=/data/security_system.db
# No secrets here: SECRET_KEY arrives at run time (Docker secret file or environment variable).

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY common.py config.py database.py models.py validators.py rate_limit.py mfa.py service_factory.py threats_service.py threat_feed.py schema.sql ./
COPY services/threats/service_app.py ./service_app.py
COPY services/threats/mock_feed.py ./mock_feed.py

# Run as an unprivileged user; /data is the mount point of the persistent volume holding the database
RUN useradd --system --create-home --uid 10001 appuser && mkdir -p /data && chown appuser /data
USER appuser

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/', timeout=2)"
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", \
     "--access-logfile", "-", "service_app:app"]
