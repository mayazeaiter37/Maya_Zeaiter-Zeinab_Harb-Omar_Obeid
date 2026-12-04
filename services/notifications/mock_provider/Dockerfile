# Docker image - mock third-party email/SMS provider (Sprint II, Professional Enhancement 2)
# Omar Obeid
#   docker build -f services/notifications/mock_provider/Dockerfile -t secir/notify-provider:1.0.0 .
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# The expected API key arrives at run time (MOCK_PROVIDER_API_KEY_FILE -> Docker secret), never in the image.
WORKDIR /app
RUN pip install --no-cache-dir flask==3.1.3 gunicorn==27.0.1
COPY services/notifications/mock_provider/mock_provider.py .
RUN useradd --system --uid 10001 appuser
USER appuser

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=2)"
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "--access-logfile", "-", "mock_provider:app"]
