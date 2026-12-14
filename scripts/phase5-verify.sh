#!/usr/bin/env bash
# One-command Phase 5 check (billing, entitlements, webhooks, CI Ship-Gate).
# Run from anywhere inside the repo:   bash scripts/phase5-verify.sh
# It: builds the web app -> re-runs the Phase 2 check (rebuilds the stack,
# applies migration 0005) -> runs the webhook signature and billing tests in a
# Rust container -> sends signed and forged webhooks to the running API ->
# proves an Audit Pass unlocks AI fixes and fix PRs at once -> prints the
# browser steps for a real Stripe test-mode purchase
# (docs/PHASE5_VERIFICATION.md).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
COMPOSE=(docker compose -f infra/docker-compose.yml --env-file .env)
API=http://127.0.0.1:8080/api/v1
ORIGIN="origin: http://localhost:3000"
JSON="content-type: application/json"
step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[31mSTOPPED: %s\033[0m\n' "$*"; exit 1; }
ok() { printf '    \033[32mok\033[0m  %s\n' "$*"; }
note() { printf '    \033[33mnote\033[0m %s\n' "$*"; }
envval() { grep -E "^$1=" .env 2>/dev/null | head -1 | cut -d= -f2- || true; }
jget() { python3 -c 'import json,sys; d=json.load(sys.stdin); exec("for k in sys.argv[1].split(\".\"): d = d[int(k)] if isinstance(d, list) else d[k]"); print(d)' "$1"; }
status_of() { # METHOD PATH JAR [BODY] -> HTTP status; body in $WORK/resp
  curl -s -o "$WORK/resp" -w '%{http_code}' -X "$1" -b "$3" -H "$ORIGIN" -H "$JSON" ${4:+-d "$4"} "$API/$2"
}

WORK="$(mktemp -d)"
cleanup() {
  [ -n "${GIT_PID:-}" ] && kill "$GIT_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

step "A. Type-check, build and audit the web app (apps/web), inside a Node container"
docker info >/dev/null 2>&1 || die "Docker is not running. Open Docker Desktop, wait for 'Engine running', then retry."
docker run --rm -v "$ROOT/apps/web:/src:ro" -e NEXT_TELEMETRY_DISABLED=1 node:22-alpine sh -ec '
  mkdir /app
  tar -C /src --exclude=./node_modules --exclude=./.next -cf - . | tar -C /app -xf -
  cd /app
  npm ci --no-audit --no-fund >/dev/null
  npm run typecheck
  npm run build > /tmp/build.log 2>&1 || { tail -40 /tmp/build.log; exit 1; }
  echo "    next build succeeded (includes the new /billing page)"
  npm audit --omit=dev
' || die "the web app did not type-check or build (output above)"
if grep -rqs "dangerouslySetInnerHTML\|style={{" apps/web/src; then die "found dangerouslySetInnerHTML or an inline style in apps/web/src"; fi
ok "no dangerouslySetInnerHTML or inline style attributes"

step "B. Phase 2 check again (rebuilds and restarts everything, applies migration 0005)"
bash scripts/phase2-verify.sh
applied="$("${COMPOSE[@]}" exec -T postgres psql -X -tA -U postgres -d shipgate -c "SELECT count(*) FROM app.schema_migrations WHERE version = '0005_billing_ci_gate.sql'")"
[ "$applied" = 1 ] || die "migration 0005_billing_ci_gate.sql was not applied"
ok "migration 0005 (entitlements, webhook idempotency, CI gate) is applied"

step "C. Webhook signature and billing tests (Stripe, Razorpay, GitHub), in a Rust container"
echo "    The first run downloads and compiles the Rust crates (5-10 minutes). Later runs reuse them."
NET="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$("${COMPOSE[@]}" ps -q postgres)")"
APP_PW="$(envval SHIPGATE_APP_DB_PASSWORD)"
docker run --rm --network "$NET" \
  -v "$ROOT/apps/api:/src:ro" \
  -v shipgate-test-cargo:/usr/local/cargo/registry \
  -v shipgate-test-target:/work/target \
  -v shipgate_pgcerts:/certs:ro \
  -e SQLX_OFFLINE=true -e CARGO_TERM_COLOR=never -e CARGO_TARGET_DIR=/work/target \
  -e DATABASE_URL="postgres://shipgate_app:${APP_PW}@postgres:5432/shipgate?sslmode=verify-full&sslrootcert=/certs/ca.crt" \
  rust:1.97-slim-bookworm sh -ec '
    mkdir -p /work/src && cd /src && tar --exclude=./target -cf - . | tar -C /work/src -xf - && cd /work/src
    echo "    -- signature unit tests (Stripe t=/v1=, Razorpay, GitHub sha256=) and PR gate decisions"
    cargo test --locked -q --lib -- billing cigate 2>&1 | grep -E "^test result|FAILED|panicked"
    echo "    -- fake Stripe and Razorpay servers: checkout, webhook verification, resolve"
    cargo test --locked -q --test fake_billing 2>&1 | grep -E "^test result|FAILED|panicked"
    echo "    -- entitlements in the real database as shipgate_app (RLS, no self-granting, idempotency)"
    cargo test --locked -q --test billing_db 2>&1 | grep -E "^test result|FAILED|panicked"
  ' | tee "$WORK/cargo.log"
grep -q FAILED "$WORK/cargo.log" && die "a Rust test failed (output above)"
[ "$(grep -c '^test result: ok' "$WORK/cargo.log")" = 3 ] || die "the Rust tests did not all run (output above)"
ok "all webhook signature, billing and entitlement tests pass"

step "D. Signed and forged webhooks against the running API"
API_URL=http://127.0.0.1:8080 \
  STRIPE_WEBHOOK_SECRET="$(envval STRIPE_WEBHOOK_SECRET)" \
  RAZORPAY_WEBHOOK_SECRET="$(envval RAZORPAY_WEBHOOK_SECRET)" \
  GITHUB_WEBHOOK_SECRET="$(envval GITHUB_WEBHOOK_SECRET)" \
  bash scripts/phase5-webhook-check.sh | sed 's/^/    /' || die "a live webhook check failed (output above)"
[ -n "$(envval STRIPE_WEBHOOK_SECRET)" ] || note "Stripe is not in .env yet, so its live check was skipped (guide step 2)"

step "E. An Audit Pass unlocks AI fixes and fix PRs immediately (through the API)"
. scripts/lib/fixture-host.sh
. scripts/lib/test-entitlement.sh
"${COMPOSE[@]}" exec -T valkey sh -c 'for p in register autofix fix_pr billing; do valkey-cli -a "$REDIS_PASSWORD" --no-auth-warning --scan --pattern "sg:rl:$p:*" | while read -r k; do valkey-cli -a "$REDIS_PASSWORD" --no-auth-warning DEL "$k" >/dev/null; done; done' || true

"$ROOT/fixtures/vulnerable-app/build-fixture.sh" "$WORK/acme-notes" >/dev/null
mkdir -p "$WORK/gitroot/fixtures"
git clone -q --mirror "$WORK/acme-notes" "$WORK/gitroot/fixtures/acme-notes.git"
git daemon --reuseaddr --base-path="$WORK/gitroot" --export-all --listen=0.0.0.0 --port=9418 "$WORK/gitroot" &
GIT_PID=$!
sleep 1
kill -0 "$GIT_PID" 2>/dev/null || die "port 9418 is already used by another program (often an old 'git daemon'). Run: pkill -f 'git daemon', then retry."

PW="Phase5-Check-$(openssl rand -hex 4)"
register() { # register JAR EMAIL
  curl -fsS -c "$1" -b "$1" -H "$ORIGIN" -H "$JSON" \
    -d "{\"email\":\"$2\",\"password\":\"$PW\",\"name\":\"Phase 5 Check\"}" "$API/auth/register" >/dev/null
}
A="$WORK/a.jar"; B="$WORK/b.jar"
register "$A" "phase5-a-$(openssl rand -hex 4)@example.com" || die "could not create a test account (API log: docker compose -f infra/docker-compose.yml --env-file .env logs api)"
register "$B" "phase5-b-$(openssl rand -hex 4)@example.com" || die "could not create the second test account"
ORG="$(curl -fsS -b "$A" -H "$ORIGIN" "$API/me" | jget organizations.0.id)"
PROJECT="$(curl -fsS -b "$A" -H "$ORIGIN" -H "$JSON" -d '{"name":"Acme Notes","repo_full_name":"fixtures/acme-notes"}' "$API/orgs/$ORG/projects" | jget project.id)"
SCAN="$(curl -fsS -b "$A" -H "$ORIGIN" -H "$JSON" -d "{\"org_id\":\"$ORG\",\"project_id\":\"$PROJECT\",\"repo\":\"fixtures/acme-notes\"}" "$API/scans" | jget scan_id)"
printf '    waiting for a workspace scan of the practice app'
for _ in $(seq 1 180); do
  st="$(curl -fsS -b "$A" -H "$ORIGIN" "$API/scans/$SCAN" | jget scan.status)"
  [ "$st" = completed ] || [ "$st" = failed ] && break
  printf '.'; sleep 5
done
echo
[ "$st" = completed ] || die "the workspace scan did not complete (status: $st)"
FINDING="$(curl -fsS -b "$A" -H "$ORIGIN" "$API/scans/$SCAN" | python3 -c '
import json, sys
d = json.load(sys.stdin)
f = [x for x in d["findings"] if x["check_key"] == "cors_settings" and x["file_path"] == "server.js"]
print(f[0]["id"] if f else "")')"
[ -n "$FINDING" ] || die "the CORS finding in server.js is missing from the scan"
ok "test workspace, project and completed scan ready"

code="$(status_of GET "orgs/$ORG/billing" "$A")"
[ "$code" = 200 ] && [ "$(jget tier <"$WORK/resp")" = free ] || die "a new workspace should be on the free plan (HTTP $code: $(cat "$WORK/resp"))"
ok "new workspace is on the free plan"
code="$(status_of GET "orgs/$ORG/billing" "$B")"
[ "$code" = 404 ] || die "another workspace could read this workspace's billing (HTTP $code)"
code="$(status_of POST billing/checkout "$B" "{\"org_id\":\"$ORG\",\"provider\":\"stripe\",\"sku\":\"solo_monthly\"}")"
[ "$code" = 404 ] || die "another workspace could start a checkout for this workspace (HTTP $code)"
ok "another workspace cannot read this billing page or buy for it"

code="$(status_of POST "findings/$FINDING/generate-fix" "$A" '{}')"
[ "$code" = 402 ] && grep -q plan_required_ai "$WORK/resp" || die "without a plan, generate-fix should be 402 plan_required_ai (got $code: $(cat "$WORK/resp"))"
ok "without a plan: AI fix is refused with 402 (payment required)"
GH_APP="$(envval GITHUB_APP_ID)"
code="$(status_of POST "findings/$FINDING/open-pr" "$A" '{}')"
if [ -n "$GH_APP" ]; then
  [ "$code" = 402 ] && grep -q plan_required_pr "$WORK/resp" || die "without a plan, open-pr should be 402 plan_required_pr (got $code: $(cat "$WORK/resp"))"
  ok "without a plan: fix PR is refused with 402 (payment required)"
else
  note "GitHub App not in .env yet, so the fix PR plan check was skipped"
fi

for prov in stripe razorpay; do
  code="$(status_of POST billing/checkout "$A" "{\"org_id\":\"$ORG\",\"provider\":\"$prov\",\"sku\":\"audit_pass\",\"project_id\":\"$PROJECT\"}")"
  if [ "$code" = 200 ]; then
    url="$(jget url <"$WORK/resp")"
    case "$url" in https://*) ok "$prov checkout page created: $url" ;; *) die "$prov checkout returned a non-https URL: $url" ;; esac
  elif [ "$code" = 400 ] && grep -qi "not configured" "$WORK/resp"; then
    note "$prov is not configured in .env, so no checkout page was created"
  else
    die "$prov checkout failed (HTTP $code: $(cat "$WORK/resp")). API log: docker compose -f infra/docker-compose.yml --env-file .env logs --tail 40 api"
  fi
done

grant_test_pass "$ORG" "$PROJECT" >/dev/null || die "could not grant the test Audit Pass"
code="$(status_of POST "findings/$FINDING/generate-fix" "$A" '{}')"
case "$code" in 200|202) ;; *) die "with an Audit Pass, generate-fix should be accepted (got $code: $(cat "$WORK/resp"))" ;; esac
code="$(status_of POST "findings/$FINDING/open-pr" "$A" '{}')"
[ "$code" != 402 ] || die "with an Audit Pass, open-pr must no longer ask for a plan"
[ -n "$GH_APP" ] || [ "$code" = 400 ] || die "open-pr without a GitHub App should be 400 (got $code)"
code="$(status_of GET "orgs/$ORG/billing" "$A")"
python3 - "$WORK/resp" "$PROJECT" <<'PY' || die "the Audit Pass is not listed on the billing page"
import json, sys
d = json.load(open(sys.argv[1]))
assert any(e["kind"] == "audit_pass" and e["project_id"] == sys.argv[2] and e["active"] for e in d["entitlements"]), d
PY
ok "after the Audit Pass (granted as a verified webhook would): AI fix accepted and fix PR no longer asks for a plan, at once"
code="$(status_of PUT "orgs/$ORG/projects/$PROJECT/ci-gate" "$A" '{"enabled":true}')"
[ "$code" = 400 ] || die "the CI gate should ask to link the GitHub App first (got $code: $(cat "$WORK/resp"))"
ok "CI Ship-Gate asks for the GitHub App link before it can be turned on"

missing=()
for v in STRIPE_SECRET_KEY STRIPE_WEBHOOK_SECRET STRIPE_PRICE_PASS_USD STRIPE_PRICE_SOLO_USD STRIPE_PRICE_AGENCY_USD; do
  [ -n "$(envval "$v")" ] || missing+=("$v")
done

cat <<MSG

────────────────────────────────────────────────────────────────────────────
Automated checks passed (A-E).

The last Phase 5 gate is a real Stripe test-mode purchase in your browser.
$( [ ${#missing[@]} -eq 0 ] && echo "Your .env has the Stripe settings." || echo "First follow docs/PHASE5_VERIFICATION.md step 2 (Stripe test keys). Missing: ${missing[*]}" )

Then (full steps: docs/PHASE5_VERIFICATION.md, step 3):
  1. In a second Ubuntu window keep this running:
       stripe listen --forward-to localhost:8080/api/v1/webhooks/stripe
  2. At http://localhost:3000 sign in, open a project whose private repository
     is linked to the GitHub App, and press Run full 19-point scan. It fails
     with "Private repositories can be scanned with an Audit Pass".
  3. Billing -> \$ USD -> pick that project -> Buy Audit Pass. Pay with card
     4242 4242 4242 4242, any future date, any CVC.
  4. Back on Billing you see "Payment confirmed" and the Audit Pass listed.
  5. Run the scan again: it now completes. Generate AI fix and Open 1-Click
     GitHub Fix PR work on its findings.

PASS for Phase 5 = A-E above passed, and steps 1-5 unlock the private scan
and fix PRs right after paying.
────────────────────────────────────────────────────────────────────────────
MSG
