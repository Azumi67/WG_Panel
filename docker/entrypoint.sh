#!/usr/bin/env bash
set -Eeuo pipefail

cd /app
umask 077
mkdir -p /app/instance /etc/wireguard
python -I -S /app/docker/saved_env.py directory /app/instance

ROLE="${WG_CONTAINER_ROLE:-panel}"
PANEL_SECRET_FILE="/app/instance/docker-secrets.env"
AGENT_SECRET_FILE="/app/instance/docker-agent-secrets.env"

truthy() {
  case "${1:-}" in
    1|true|TRUE|yes|YES|on|ON) return 0 ;;
    *) return 1 ;;
  esac
}

load_saved_env() {
  local file="$1" values line key value
  # Preserve old %q files without executing any content from the state volume.
  values="$(python -I -S /app/docker/saved_env.py read "$file")" || exit 78
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    key="${line%%=*}"
    value="${line#*=}"
    case "$key" in
      FLASK_SECRET_KEY|FERNET_KEY|API_KEY|SETUP_TOKEN) export "$key=$value" ;;
      WG_FIELD_ENCRYPTION_KEY)
        if [ "$ROLE" = panel ] || [ "$ROLE" = reseller-worker ]; then export "$key=$value"; fi ;;
      *) echo "ERROR: unknown saved secret field." >&2; exit 78 ;;
    esac
  done <<< "$values"
}

verify_secret() {
  local supplied="$1" saved="$2" label="$3"
  if [ -n "$supplied" ] && [ -n "$saved" ] && [ "$supplied" != "$saved" ] && ! truthy "${WG_DOCKER_ALLOW_SECRET_CHANGE:-0}"; then
    echo "ERROR: $label differs from the persisted key. Verify encryption recovery before intentionally changing keys." >&2
    exit 78
  fi
}

verify_field_key() {
  if [ -n "$1" ] && [ -n "$2" ] && [ "$1" != "$2" ]; then
    echo 'ERROR: independent field encryption key differs from persisted state. It will not be replaced.' >&2
    exit 78
  fi
}

wait_database() {
  python - <<'PYDB'
import os, time
import psycopg
from panel_core.postgres_security import normalize_database_url, connection_options, PostgresPolicyError
try:
    raw, _ = normalize_database_url(os.environ['DATABASE_URL'])
    options = connection_options(raw, 'maintenance')
except PostgresPolicyError as exc:
    raise SystemExit(str(exc)) from None
uri = raw.replace('postgresql+psycopg://','postgresql://',1)
end = time.monotonic()+90
while True:
    try:
        with psycopg.connect(uri, **options) as conn:
            conn.execute('SELECT 1')
        break
    except psycopg.Error:
        if time.monotonic() >= end:
            raise SystemExit('PostgreSQL not ready; check database and connection settings')
        time.sleep(2)
PYDB
}

write_panel_secrets() {
  local secret="${FLASK_SECRET_KEY:-}"
  local fernet="${FERNET_KEY:-}"
  local api="${API_KEY:-}"

  if [ -z "$secret" ]; then
    secret="$(python - <<'PY'
import secrets
print(secrets.token_urlsafe(48))
PY
)"
  fi
  if [ -z "$fernet" ]; then
    fernet="$(python - <<'PY'
from cryptography.fernet import Fernet
print(Fernet.generate_key().decode())
PY
)"
  fi
  if [ -z "$api" ]; then
    api="$(python - <<'PY'
import secrets
print(secrets.token_urlsafe(32))
PY
)"
  fi

  if [ -z "${SETUP_TOKEN:-}" ]; then
    SETUP_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
  fi
  export SETUP_TOKEN
  export FLASK_SECRET_KEY="$secret"
  export FERNET_KEY="$fernet"
  export API_KEY="$api"

  local tmp
  tmp="$(mktemp "${PANEL_SECRET_FILE}.XXXXXX")"
  {
    printf 'FLASK_SECRET_KEY=%q\n' "$FLASK_SECRET_KEY"
    printf 'FERNET_KEY=%q\n' "$FERNET_KEY"
    printf 'API_KEY=%q\n' "$API_KEY"
    printf 'SETUP_TOKEN=%q\n' "$SETUP_TOKEN"
    if [ -n "${WG_FIELD_ENCRYPTION_KEY:-}" ]; then
      printf 'WG_FIELD_ENCRYPTION_KEY=%q\n' "$WG_FIELD_ENCRYPTION_KEY"
    fi
  } > "$tmp"
  chmod 0600 "$tmp"
  mv -f "$tmp" "$PANEL_SECRET_FILE"
}

write_agent_secret() {
  local api="${API_KEY:-}"
  if [ -z "$api" ]; then
    api="$(python - <<'PY'
import secrets
print(secrets.token_urlsafe(32))
PY
)"
  fi
  export API_KEY="$api"
  local tmp
  tmp="$(mktemp "${AGENT_SECRET_FILE}.XXXXXX")"
  printf 'API_KEY=%q\n' "$API_KEY" > "$tmp"
  chmod 0600 "$tmp"
  mv -f "$tmp" "$AGENT_SECRET_FILE"
}

case "$ROLE" in
  panel)
    saved_flask="${FLASK_SECRET_KEY:-}"
    saved_fernet="${FERNET_KEY:-}"
    saved_api="${API_KEY:-}"
    supplied_setup="${SETUP_TOKEN:-}"
    supplied_field="${WG_FIELD_ENCRYPTION_KEY:-}"
    unset WG_FIELD_ENCRYPTION_KEY
    load_saved_env "$PANEL_SECRET_FILE"
    [ -z "$supplied_setup" ] || SETUP_TOKEN="$supplied_setup"
    if [ -s "$PANEL_SECRET_FILE" ]; then
      verify_secret "$saved_flask" "${FLASK_SECRET_KEY:-}" FLASK_SECRET_KEY
      verify_secret "$saved_fernet" "${FERNET_KEY:-}" FERNET_KEY
      verify_secret "$saved_api" "${API_KEY:-}" API_KEY
      verify_field_key "$supplied_field" "${WG_FIELD_ENCRYPTION_KEY:-}"
    fi
    [ -n "$saved_flask" ] && FLASK_SECRET_KEY="$saved_flask"
    [ -n "$saved_fernet" ] && FERNET_KEY="$saved_fernet"
    [ -n "$saved_api" ] && API_KEY="$saved_api"
    [ -z "$supplied_field" ] || export WG_FIELD_ENCRYPTION_KEY="$supplied_field"
    export DATABASE_URL="${DATABASE_URL:?DATABASE_URL must point to PostgreSQL; migrate existing data before launching}"
    wait_database
    # Authenticate existing encrypted data before persisting a newly supplied key.
    python - <<'PYKEY'
import os
from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool
from panel_core.postgres_security import normalize_database_url, connection_options
from panel_core.field_encryption import configured_key, probe_database_key
try:
    url, _ = normalize_database_url(os.environ['DATABASE_URL'])
    engine = create_engine(url, poolclass=NullPool, hide_parameters=True, connect_args=connection_options(url, 'maintenance'))
    try:
        with engine.connect() as conn:
            probe_database_key(conn, configured_key())
    finally:
        engine.dispose()
except Exception:
    raise SystemExit('Database credential key validation failed. Persisted keys were not changed.') from None
PYKEY
    write_panel_secrets
    export LOG_LEVEL="${LOG_LEVEL:-INFO}"
    export SECURE_COOKIES="${SECURE_COOKIES:-0}"
    export WIREGUARD_CONF_PATH="${WIREGUARD_CONF_PATH:-/etc/wireguard}"
    export BIND="${BIND:-0.0.0.0:8000}"
    export USE_GUNICORN="${USE_GUNICORN:-1}"
    ;;
  bot)
    saved_api="${API_KEY:-}"
    saved_fernet="${FERNET_KEY:-}"
    if [ -z "$saved_api" ] || [ -z "$saved_fernet" ]; then
      for _ in $(seq 1 60); do
        [ -f "$PANEL_SECRET_FILE" ] && break
        sleep 0.5
      done
    fi
    if [ -f "$PANEL_SECRET_FILE" ]; then
      load_saved_env "$PANEL_SECRET_FILE"
      verify_secret "$saved_fernet" "${FERNET_KEY:-}" FERNET_KEY
    fi
    [ -n "$saved_api" ] && API_KEY="$saved_api"
    [ -n "$saved_fernet" ] && export FERNET_KEY="$saved_fernet"
    if [ -z "${API_KEY:-}" ]; then
      echo "ERROR: panel API key unavailable; start the panel first or set API_KEY." >&2
      exit 78
    fi
    export API_KEY
    export PANEL_API_KEY="${PANEL_API_KEY:-$API_KEY}"
    export LOG_LEVEL="${LOG_LEVEL:-INFO}"
    ;;
  reseller-worker)
    supplied_field="${WG_FIELD_ENCRYPTION_KEY:-}"
    unset WG_FIELD_ENCRYPTION_KEY
    for _ in $(seq 1 60); do
      [ -s "$PANEL_SECRET_FILE" ] && break
      sleep 0.5
    done
    load_saved_env "$PANEL_SECRET_FILE"
    verify_field_key "$supplied_field" "${WG_FIELD_ENCRYPTION_KEY:-}"
    if [ -n "$supplied_field" ] && [ -z "${WG_FIELD_ENCRYPTION_KEY:-}" ]; then
      echo 'ERROR: start and verify the panel with its field key before starting database workers.' >&2
      exit 78
    fi
    if [ -z "${FLASK_SECRET_KEY:-}" ] || [ -z "${FERNET_KEY:-}" ] || [ -z "${API_KEY:-}" ]; then
      echo "ERROR: panel secrets unavailable; start the panel before reseller workers." >&2
      exit 78
    fi
    export FLASK_SECRET_KEY FERNET_KEY API_KEY
    export DATABASE_URL="${DATABASE_URL:?DATABASE_URL must point to the same PostgreSQL database as panel}"
    wait_database
    ;;
  agent)
    saved_api="${API_KEY:-}"
    load_saved_env "$AGENT_SECRET_FILE"
    if [ -s "$AGENT_SECRET_FILE" ]; then verify_secret "$saved_api" "${API_KEY:-}" API_KEY; fi
    [ -n "$saved_api" ] && API_KEY="$saved_api"
    write_agent_secret

    export WIREGUARD_CONF_PATH="${WIREGUARD_CONF_PATH:-/etc/wireguard}"
    export BIND="${BIND:-0.0.0.0:9898}"
    export USE_GUNICORN="${USE_GUNICORN:-1}"
    ;;
  *)
    echo "ERROR: unsupported WG_CONTAINER_ROLE=$ROLE (use panel, bot, reseller-worker, or agent)" >&2
    exit 64
    ;;
esac

if [ "$ROLE" = "bot" ] && [ "$#" -eq 0 ]; then
  set -- python telegram_bot.py
elif [ "$ROLE" = "agent" ] && [ "$#" -eq 0 ]; then
  set -- python agent/node_agent.py
elif [ "$ROLE" = "panel" ] && [ "$#" -eq 0 ]; then
  set -- python app.py
fi

exec "$@"
