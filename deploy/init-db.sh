#!/bin/sh
# First start only: the login the API and worker use. It owns nothing and cannot bypass row security.
set -eu
psql -v ON_ERROR_STOP=1 -v pw="$LW_APP_DB_PASSWORD" -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<'SQL'
CREATE ROLE layerwatch_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'pw';
SQL
