#!/usr/bin/env bash
# First-boot only (docker-entrypoint-initdb.d): apply the schema.
set -euo pipefail
/usr/local/bin/shipgate-migrate
