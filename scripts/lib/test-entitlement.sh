# Test helper for the verify scripts: grants an Audit Pass straight in the
# database, exactly as a verified payment webhook would, through the same
# app.apply_entitlement() function, run as the database owner. It is a
# shortcut for automated checks only; the API itself can never call it with
# user input (it grants only after a provider-confirmed webhook).
#   grant_test_pass ORG_ID PROJECT_ID
# Needs COMPOSE=(docker compose -f infra/docker-compose.yml --env-file .env).
grant_test_pass() {
  "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -X -q -tA -U postgres -d shipgate \
    -v org="$1" -v proj="$2" -v ref="cs_test_verify_$(openssl rand -hex 8)" <<'SQL'
SELECT app.apply_entitlement(:'org'::uuid, :'proj'::uuid, 'audit_pass', 'stripe', :'ref',
                             true, now() + interval '30 days');
SQL
}
