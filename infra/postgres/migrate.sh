#!/usr/bin/env bash
# Applies every migrations/*.sql exactly once, in order, as the database OWNER
# (never as shipgate_app). Tracks applied files in app.schema_migrations.
#   Inside the compose container: docker compose exec postgres /usr/local/bin/shipgate-migrate
#   Anywhere else:                PGHOST=... PGUSER=... PGDATABASE=... MIGRATIONS_DIR=... ./migrate.sh
set -euo pipefail
DIR="${MIGRATIONS_DIR:-/migrations}"
# Only warnings and errors: idempotent "already exists" NOTICEs are noise.
export PGOPTIONS="${PGOPTIONS:-} -c client_min_messages=warning"
PSQL=(psql -v ON_ERROR_STOP=1 -X -q --username "${PGUSER:-${POSTGRES_USER:-postgres}}" --dbname "${PGDATABASE:-${POSTGRES_DB:-shipgate}}")

"${PSQL[@]}" <<'SQL'
CREATE SCHEMA IF NOT EXISTS app;
CREATE TABLE IF NOT EXISTS app.schema_migrations (
    version    text PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);
SQL

shopt -s nullglob
for f in "$DIR"/*.sql; do
  v="$(basename "$f")"
  applied="$("${PSQL[@]}" -tA -v v="$v" <<'SQL'
SELECT count(*) FROM app.schema_migrations WHERE version = :'v';
SQL
)"
  if [ "$applied" = "0" ]; then
    echo "applying $v"
    "${PSQL[@]}" -f "$f"
    "${PSQL[@]}" -v v="$v" <<'SQL'
INSERT INTO app.schema_migrations (version) VALUES (:'v');
SQL
  fi
done
echo "migrations up to date"
