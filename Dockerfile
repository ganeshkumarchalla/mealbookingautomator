FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=10001:10001 . .

ENV DATA_DIR=/data \
    PLAYWRIGHT_CHANNEL= \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
EXPOSE 8000

RUN addgroup --gid 10001 app && adduser --uid 10001 --gid 10001 --disabled-password --gecos "" app \
    && mkdir -p /data && chown 10001:10001 /data && chmod 700 /data

USER app

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"]

CMD ["sh", "-c", "ulimit -c 0; exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --no-server-header"]
