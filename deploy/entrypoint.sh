#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${DETONATE_DB_PATH:-/var/lib/detonate/detonate.db}"
BASELINE_PATH="${DETONATE_BASELINE_DB_PATH:-/app/baseline/detonate_release.db}"
TLS_MODE="${DETONATE_TLS_MODE:-auto}"

mkdir -p "$(dirname "$DB_PATH")"
if [ ! -s "$DB_PATH" ] && [ -f "$BASELINE_PATH" ]; then
  cp "$BASELINE_PATH" "$DB_PATH"
fi

if [ "$TLS_MODE" = "http" ]; then
  exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --app-dir /app/backend
fi

if [ -z "${DETONATE_PUBLIC_URL:-}" ]; then
  echo "ERROR: DETONATE_PUBLIC_URL is required when DETONATE_TLS_MODE=auto" >&2
  exit 1
fi

CADDY_DOMAIN="$(python3 -c 'import os,urllib.parse; u=os.environ["DETONATE_PUBLIC_URL"].strip(); h=urllib.parse.urlparse(u).hostname or u.split("://")[-1].split("/")[0].split(":")[0]; assert h, "Invalid DETONATE_PUBLIC_URL"; print(h)')"
export CADDY_DOMAIN

uvicorn app.main:app --host 127.0.0.1 --port 8000 --app-dir /app/backend &
UVICORN_PID=$!

cleanup() {
  kill -TERM "${UVICORN_PID:-}" 2>/dev/null || true
  kill -TERM "${CADDY_PID:-}" 2>/dev/null || true
}
trap cleanup TERM INT

for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:8000/health >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "$UVICORN_PID" 2>/dev/null; then
    wait "$UVICORN_PID"
    exit 1
  fi
  sleep 0.25
done

caddy run --config /etc/caddy/Caddyfile --adapter caddyfile &
CADDY_PID=$!

set +e
wait -n "$UVICORN_PID" "$CADDY_PID"
EXIT_CODE=$?
set -e

cleanup
wait || true
exit "$EXIT_CODE"
