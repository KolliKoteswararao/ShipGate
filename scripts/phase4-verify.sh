#!/usr/bin/env bash
# One-command Phase 4 check (AI auto-fix, GitHub fix PRs, signed PDF certificate).
# Run from anywhere inside the repo:   bash scripts/phase4-verify.sh
# It: type-checks and builds the web app -> re-runs the whole Phase 2 check
# (rebuilds the stack, applies migration 0004, end-to-end fixture scan) -> runs
# a workspace scan through the API, downloads and verifies the signed PDF
# certificate, checks tenant isolation and runs a real AI fix job -> reports
# whether the GitHub App is configured and prints the browser steps for the
# 1-click fix pull request (docs/PHASE4_VERIFICATION.md).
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
  echo "    next build succeeded"
  npm audit --omit=dev
' || die "the web app did not type-check or build (output above)"
if grep -rqs "dangerouslySetInnerHTML\|style={{" apps/web/src; then die "found dangerouslySetInnerHTML or an inline style in apps/web/src"; fi
ok "no dangerouslySetInnerHTML or inline style attributes"

step "B. Phase 2 check again (rebuilds and restarts everything, applies migration 0004)"
bash scripts/phase2-verify.sh

step "C. Workspace scan, signed certificate, isolation and an AI fix job (through the API)"
. scripts/lib/fixture-host.sh
HOST_IP="$(fixture_host_ip)"
# Test convenience: reset the per-IP limits these checks use, so re-runs work.
"${COMPOSE[@]}" exec -T valkey sh -c 'for p in register autofix certificate cert_verify; do valkey-cli -a "$REDIS_PASSWORD" --no-auth-warning --scan --pattern "sg:rl:$p:*" | while read -r k; do valkey-cli -a "$REDIS_PASSWORD" --no-auth-warning DEL "$k" >/dev/null; done; done' || true

"$ROOT/fixtures/vulnerable-app/build-fixture.sh" "$WORK/acme-notes" >/dev/null
mkdir -p "$WORK/gitroot/fixtures"
git clone -q --mirror "$WORK/acme-notes" "$WORK/gitroot/fixtures/acme-notes.git"
git daemon --reuseaddr --base-path="$WORK/gitroot" --export-all --listen=0.0.0.0 --port=9418 "$WORK/gitroot" &
GIT_PID=$!
sleep 1
kill -0 "$GIT_PID" 2>/dev/null || die "port 9418 is already used by another program (often an old 'git daemon'). Stop it and retry."

PW="Phase4-Check-$(openssl rand -hex 4)"
register() { # register JAR EMAIL
  curl -fsS -c "$1" -b "$1" -H "$ORIGIN" -H "$JSON" \
    -d "{\"email\":\"$2\",\"password\":\"$PW\",\"name\":\"Phase 4 Check\"}" "$API/auth/register" >/dev/null
}
A="$WORK/a.jar"; B="$WORK/b.jar"
register "$A" "phase4-a-$(openssl rand -hex 4)@example.com" || die "could not create a test account (API log: docker compose -f infra/docker-compose.yml --env-file .env logs api)"
register "$B" "phase4-b-$(openssl rand -hex 4)@example.com" || die "could not create the second test account"
ORG="$(curl -fsS -b "$A" -H "$ORIGIN" "$API/me" | jget organizations.0.id)"
PROJECT="$(curl -fsS -b "$A" -H "$ORIGIN" -H "$JSON" -d '{"name":"Acme Notes","repo_full_name":"fixtures/acme-notes"}' "$API/orgs/$ORG/projects" | jget project.id)"
SCAN="$(curl -fsS -b "$A" -H "$ORIGIN" -H "$JSON" -d "{\"org_id\":\"$ORG\",\"project_id\":\"$PROJECT\",\"repo\":\"fixtures/acme-notes\"}" "$API/scans" | jget scan_id)"
ok "test workspace, project and scan created (scan $SCAN)"

code="$(curl -s -o /dev/null -w '%{http_code}' -b "$A" -H "$ORIGIN" "$API/scans/$SCAN/certificate.pdf")"
[ "$code" = 409 ] || die "certificate before the scan finished should be 409, got $code"
ok "no certificate while the scan is still running"

printf '    waiting for the scan'
for _ in $(seq 1 180); do
  st="$(curl -fsS -b "$A" -H "$ORIGIN" "$API/scans/$SCAN" | jget scan.status)"
  [ "$st" = completed ] || [ "$st" = failed ] && break
  printf '.'; sleep 5
done
echo
[ "$st" = completed ] || die "the workspace scan did not complete (status: $st)"
ok "workspace scan completed"

HDRS="$WORK/cert.h"
curl -fsS -b "$A" -H "$ORIGIN" -D "$HDRS" -o "$WORK/cert.pdf" "$API/scans/$SCAN/certificate.pdf" || die "certificate download failed"
grep -qi '^content-type: application/pdf' "$HDRS" || die "certificate is not served as application/pdf"
grep -qi '^cache-control: no-store' "$HDRS" || die "certificate response must not be cached"
head -c 8 "$WORK/cert.pdf" | grep -q '%PDF-1.7' || die "downloaded file is not a PDF"
CERT="$(python3 -c 'import re,sys; m=re.search(rb"certificate:([0-9a-f-]{36})", open(sys.argv[1],"rb").read()); print(m.group(1).decode() if m else "")' "$WORK/cert.pdf")"
[ -n "$CERT" ] || die "the PDF does not carry its certificate ID"
curl -fsS -b "$A" -H "$ORIGIN" -o "$WORK/cert2.pdf" "$API/scans/$SCAN/certificate.pdf"
CERT2="$(python3 -c 'import re,sys; print(re.search(rb"certificate:([0-9a-f-]{36})", open(sys.argv[1],"rb").read()).group(1).decode())' "$WORK/cert2.pdf")"
[ "$CERT" = "$CERT2" ] || die "downloading twice issued two certificates for the same result"
VERIFY="$(curl -fsS -H "$ORIGIN" "$API/certificates/$CERT")"
[ "$(printf '%s' "$VERIFY" | jget valid)" = True ] || die "the certificate signature did not verify: $VERIFY"
[ "$(printf '%s' "$VERIFY" | jget payload.scan_id)" = "$SCAN" ] || die "the certificate is for a different scan"
cp "$WORK/cert.pdf" "$ROOT/phase4-sample-certificate.pdf"
ok "signed PDF certificate downloaded, re-download reuses it, and its Ed25519 signature verifies"
ok "saved a copy as phase4-sample-certificate.pdf (open it; verify page: http://localhost:3000/verify/$CERT)"

FINDING="$(curl -fsS -b "$A" -H "$ORIGIN" "$API/scans/$SCAN" | python3 -c '
import json, sys
d = json.load(sys.stdin)
f = [x for x in d["findings"] if x["check_key"] == "cors_settings" and x["file_path"] == "server.js"]
print(f[0]["id"] if f else "")')"
[ -n "$FINDING" ] || die "the CORS finding in server.js is missing from the scan"
for path in "findings/$FINDING" "scans/$SCAN/certificate.pdf"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -b "$B" -H "$ORIGIN" "$API/$path")"
  [ "$code" = 404 ] || die "another workspace could open /$path (HTTP $code)"
done
code="$(curl -s -o /dev/null -w '%{http_code}' -X POST -b "$B" -H "$ORIGIN" -H "$JSON" -d '{}' "$API/findings/$FINDING/generate-fix")"
[ "$code" = 404 ] || die "another workspace could request a fix for this finding (HTTP $code)"
ok "another workspace cannot see the finding, its certificate, or request its fix"

# Since Phase 5, AI fixes need a plan (or the org's own Claude key). Grant
# this test project an Audit Pass the way a paid webhook would.
. scripts/lib/test-entitlement.sh
grant_test_pass "$ORG" "$PROJECT" >/dev/null || die "could not grant the test Audit Pass (is migration 0005 applied?)"
curl -fsS -X POST -b "$A" -H "$ORIGIN" -H "$JSON" -d '{}' "$API/findings/$FINDING/generate-fix" >/dev/null || die "generate-fix was refused"
printf '    waiting for the AI fix job'
for _ in $(seq 1 120); do
  FIX="$(curl -fsS -b "$A" -H "$ORIGIN" "$API/findings/$FINDING")"
  state="$(printf '%s' "$FIX" | jget finding.fix_state)"
  case "$state" in queued|running) printf '.'; sleep 3 ;; *) break ;; esac
done
echo
err="$(printf '%s' "$FIX" | jget finding.fix_error)"
if [ -z "$(envval ANTHROPIC_API_KEY)" ]; then
  [ "$state" = failed ] && [ "$err" = ai_not_configured ] || die "without an AI key the job should stop with ai_not_configured, got $state/$err"
  ok "fix job ran and stopped cleanly: no ANTHROPIC_API_KEY in .env yet (see the guide, step 2)"
  AI_DONE=no
else
  case "$state" in
    ready)
      [ "$(printf '%s' "$FIX" | jget finding.ai_diff_valid)" = True ] || die "fix marked ready but not validated"
      ok "Claude wrote a fix for the CORS finding and it passed git apply --check"
      printf '%s' "$FIX" | jget finding.ai_diff | sed 's/^/        /' ;;
    manual)
      note "Claude's diff did not pass git apply --check twice ($err); it is kept as a manual diff. Try Regenerate in the browser." ;;
    failed)
      [ "$err" = ai_request_rejected ] && die "Claude rejected the request. Its reason is in the worker log: docker compose -f infra/docker-compose.yml --env-file .env logs worker | grep 'AI request rejected'. The usual cause is an API account with no credits (console.anthropic.com -> Billing)."
      [ "$err" = ai_key_invalid ] && die "Claude rejected the API key. Check ANTHROPIC_API_KEY in .env (it starts with sk-ant-), then re-run."
      die "the AI fix job failed: $err (worker log: docker compose -f infra/docker-compose.yml --env-file .env logs worker)" ;;
    *)
      die "the AI fix job failed: $err (worker log: docker compose -f infra/docker-compose.yml --env-file .env logs worker)" ;;
  esac
  AI_DONE=yes
fi

step "D. GitHub App settings"
missing=()
for v in GITHUB_APP_ID GITHUB_APP_SLUG GITHUB_APP_PRIVATE_KEY_BASE64 GITHUB_WEBHOOK_SECRET GITHUB_CLIENT_ID GITHUB_CLIENT_SECRET ANTHROPIC_API_KEY; do
  [ -n "$(envval "$v")" ] || missing+=("$v")
done
if [ ${#missing[@]} -eq 0 ]; then
  ok "GitHub App, GitHub sign-in and Claude key are set in .env"
  GH_READY=yes
else
  note "not set in .env yet: ${missing[*]}"
  GH_READY=no
fi

cat <<EOF

────────────────────────────────────────────────────────────────────────────
Automated checks passed (A-C).

The last Phase 4 gate is a real pull request on GitHub, done in your browser.
$( [ "$GH_READY" = yes ] && echo "Your .env is ready for it." || echo "First follow docs/PHASE4_VERIFICATION.md steps 1-3 (create the GitHub App, fill .env, re-run this script)." )

Then, at http://localhost:3000 (full steps: docs/PHASE4_VERIFICATION.md, step 4):
  1. Settings -> Connect GitHub.
  2. Dashboard -> New project with your test repository (for example
     <your-github-name>/shipgate-fix-test). On the project page: Install GitHub App,
     then Link repository.
  3. Run full 19-point scan. Open CORS Settings -> Auto-Fix Diff -> Generate AI fix.
  4. When it shows "Passes git apply --check", press Open 1-Click GitHub Fix PR.
  5. Open the pull request on GitHub: it must be on a shipgate/fix-* branch,
     contain only the shown change, and say "Able to merge".
  6. Press Download PDF Certificate and open the file.

PASS for Phase 4 = A-C above passed, and steps 1-6 produce a clean, mergeable
pull request and a certificate whose verify link says "Genuine".
────────────────────────────────────────────────────────────────────────────
EOF
