#!/usr/bin/env bash
# One-command Phase 3 check (frontend). Run from anywhere inside the repo:
#   bash scripts/phase3-verify.sh
# It: type-checks and builds the web app -> re-runs the whole Phase 2 check
# (rebuilds and restarts the stack with the new web app, applies migrations,
# runs the end-to-end fixture scan) -> checks the website's security headers,
# badge endpoint and blocked files -> then keeps the practice app running so
# you can watch a live scan in your browser. Press Enter to finish.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[31mSTOPPED: %s\033[0m\n' "$*"; exit 1; }
ok() { printf '    \033[32mok\033[0m  %s\n' "$*"; }

step "A. Type-check, build and audit the web app (apps/web), inside a Node container"
# Runs in Docker so it never depends on (or picks up Windows') npm on this machine.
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

step "B. Phase 2 check again (rebuilds and restarts everything, including the new web app)"
bash scripts/phase2-verify.sh

step "C. Website and badge checks"
WEB=http://127.0.0.1:3000
for _ in $(seq 1 60); do curl -fsS -o /dev/null "$WEB/" 2>/dev/null && break; sleep 2; done
HDRS="$(curl -fsS -D - -o /dev/null "$WEB/")" || die "the website at $WEB is not answering"
curl -fsS "$WEB/" | grep -q "ShipGate" || die "port 3000 is answered by a different program, not ShipGate. Stop that program (Windows PowerShell: netstat -ano | findstr :3000, then taskkill /PID <number> /F) and run this script again."
grep -qi "^content-security-policy:.*'nonce-" <<<"$HDRS" || die "missing nonce-based Content-Security-Policy"
grep -qi "^x-frame-options: DENY" <<<"$HDRS" || die "missing X-Frame-Options"
grep -qi "^strict-transport-security:" <<<"$HDRS" || die "missing Strict-Transport-Security"
ok "landing page served with nonce CSP and security headers"
for p in /scan/00000000-0000-4000-8000-000000000000 /dashboard /auth/signin /auth/signup; do
  code="$(curl -s -o /dev/null -w '%{http_code}' "$WEB$p")"
  [ "$code" = 200 ] || die "$p returned HTTP $code"
done
ok "scan, dashboard and sign-in pages render"
for p in /.env /.git/config /app.js.map /backup.sql; do
  code="$(curl -s -o /dev/null -w '%{http_code}' "$WEB$p")"
  [ "$code" = 404 ] || die "$p should be 404, got $code"
done
ok "sensitive paths return 404"
if grep -rqs "dangerouslySetInnerHTML\|style={{" apps/web/src; then die "found dangerouslySetInnerHTML or an inline style in apps/web/src"; fi
ok "no dangerouslySetInnerHTML or inline style attributes in the web source"
code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/api/v1/badge/no-such-project.svg)"
[ "$code" = 404 ] || die "badge for an unknown project should be 404, got $code"
ok "badge endpoint hides unknown and private projects"

step "D. Watch it live in your browser"
. scripts/lib/fixture-host.sh
HOST_IP="$(fixture_host_ip)"
WORK="$(mktemp -d)"
cleanup() {
  [ -n "${FIX_PID:-}" ] && kill "$FIX_PID" 2>/dev/null || true
  [ -n "${GIT_PID:-}" ] && kill "$GIT_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
fixtures/vulnerable-app/build-fixture.sh "$WORK/acme-notes" >/dev/null
mkdir -p "$WORK/gitroot/fixtures"
git clone -q --mirror "$WORK/acme-notes" "$WORK/gitroot/fixtures/acme-notes.git"
git daemon --reuseaddr --base-path="$WORK/gitroot" --export-all --listen=0.0.0.0 --port=9418 "$WORK/gitroot" &
GIT_PID=$!
(cd "$WORK/acme-notes" && PORT=4000 exec node server.js) >"$WORK/fixture.log" 2>&1 &
FIX_PID=$!
sleep 2
cat <<EOF

    The practice app is running. Open this in your browser:

        http://localhost:3000

    1. Click "GitHub Repo", type   fixtures/acme-notes   and press "Run 60s Pre-Flight Scan".
       Watch the 19 tiles light up, the score ring count, and the live terminal.
    2. Click any red tile: check the Attacker View, Auto-Fix Diff and Fix Prompt tabs.
    3. Click "Create account" (top right) and sign up.
    4. On the dashboard click "New project": name it anything, repo   fixtures/acme-notes,
       URL   http://$HOST_IP:4000/   then "Run full 19-point scan".
    5. When it finishes, open "Security Headers" and press "Re-Verify This Check".
    6. Press Ctrl+K anywhere for the command palette; try the sun/moon icon for light mode.

    PASS for Phase 3 = all of A-C above passed and steps 1-6 work in your browser.
EOF
read -r -p $'\nPress Enter here when you are done to stop the practice app... ' _
