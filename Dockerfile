FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=10001:10001 . .

ENV DATA_DIR=/data
ENV PLAYWRIGHT_CHANNEL=
EXPOSE 8000

RUN addgroup --gid 10001 app && adduser --uid 10001 --gid 10001 --disabled-password --gecos "" app \
    && mkdir -p /data && chown 10001:10001 /data

# Set secure file permissions on data directory
RUN chmod 700 /data

USER app

# Ensure database and key files have secure permissions on first run
RUN mkdir -p /data && chmod 600 /data 2>/dev/null || true

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
