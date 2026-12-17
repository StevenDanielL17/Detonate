# syntax=docker/dockerfile:1

FROM node:22-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM caddy:2.9-alpine AS caddy-bin

FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app/backend" \
    XDG_DATA_HOME="/data" \
    XDG_CONFIG_HOME="/data/config" \
    DETONATE_DEPLOY_MODE="public" \
    DETONATE_ALLOW_LOCAL="false" \
    DETONATE_TLS_MODE="auto" \
    DETONATE_LIVE_ENABLED="false" \
    DETONATE_DAILY_DETONATION_CAP="10" \
    DETONATE_DAILY_PROMPT_TOKEN_CAP="100000" \
    DETONATE_LIVE_TIMEOUT_SECONDS="60" \
    DETONATE_RATE_LIMIT_PER_MIN="6" \
    DETONATE_RETENTION_DAYS="7" \
    DETONATE_BASELINE_DB_PATH="/app/baseline/detonate_release.db" \
    DETONATE_DB_PATH="/var/lib/detonate/detonate.db"

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.9.30 /uv /usr/local/bin/uv
COPY --from=caddy-bin /usr/bin/caddy /usr/bin/caddy
RUN setcap cap_net_bind_service=+ep /usr/bin/caddy

WORKDIR /app

# Install locked backend runtime dependencies first for layer caching
COPY pyproject.toml uv.lock ./
COPY backend/pyproject.toml ./backend/pyproject.toml
COPY backend/app/__init__.py ./backend/app/__init__.py
RUN uv sync --frozen --no-dev --package detonate-backend

# Copy application source, curated DB baseline, seed scripts, corpus metadata, and built SPA
COPY backend/app ./backend/app
COPY seeds ./seeds
COPY corpus/manifest.json corpus/ledger.json ./corpus/
COPY backend/detonate_release.db /app/baseline/detonate_release.db
COPY --from=frontend-builder /build/frontend/dist ./frontend/dist
COPY Caddyfile /etc/caddy/Caddyfile
COPY deploy/entrypoint.sh /app/deploy/entrypoint.sh

RUN sed -i 's/\r$//' /app/deploy/entrypoint.sh \
    && chmod 0755 /app/deploy/entrypoint.sh \
    && groupadd --system --gid 10001 detonate \
    && useradd --system --uid 10001 --gid 10001 --home-dir /home/detonate --create-home detonate \
    && mkdir -p /var/lib/detonate /data /data/config \
    && chown -R detonate:detonate /app /var/lib/detonate /data

USER detonate

EXPOSE 80 443 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${PORT:-8000}/health" || exit 1

ENTRYPOINT ["/app/deploy/entrypoint.sh"]
