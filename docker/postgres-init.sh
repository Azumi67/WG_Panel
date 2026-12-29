#!/usr/bin/env bash
# Runs only on the first initialization of a new PostgreSQL volume.
# The official image owns database storage as postgres; WGPanel connects as wgpanel.
set -e
if [ -z "${WG_DB_APP_PASSWORD:-}" ] || [ "$WG_DB_APP_PASSWORD" = CHANGE_ME ] || [ "${#WG_DB_APP_PASSWORD}" -lt 24 ]; then
  echo 'Set a strong independent PG_PASSWORD (at least 24 characters) before initializing PostgreSQL.' >&2
  exit 1
fi
if [ "${WG_DB_APP_PASSWORD}" = "${POSTGRES_PASSWORD:-}" ]; then
  echo 'The PostgreSQL administrator and WGPanel application passwords must differ.' >&2
  exit 1
fi
# psql gets the password from the environment, not the command line.
psql -X --no-password --username "$POSTGRES_USER" --dbname postgres -v ON_ERROR_STOP=1 --quiet <<'SQL'
\getenv app_password WG_DB_APP_PASSWORD
SET password_encryption='scram-sha-256';
CREATE ROLE wgpanel LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
CREATE DATABASE wgpanel OWNER wgpanel;
REVOKE CONNECT, TEMPORARY ON DATABASE wgpanel FROM PUBLIC;
\connect wgpanel
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
