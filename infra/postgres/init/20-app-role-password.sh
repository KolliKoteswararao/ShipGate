#!/usr/bin/env bash
# First-boot only: give the least-privilege app role its password. The value is
# passed as a psql variable (:'pw'), never interpolated into SQL text.
set -euo pipefail
: "${SHIPGATE_APP_DB_PASSWORD:?SHIPGATE_APP_DB_PASSWORD must be set}"
psql -v ON_ERROR_STOP=1 -X -q --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v pw="$SHIPGATE_APP_DB_PASSWORD" <<'SQL'
ALTER ROLE shipgate_app WITH PASSWORD :'pw';
SQL
echo "shipgate_app password set"
