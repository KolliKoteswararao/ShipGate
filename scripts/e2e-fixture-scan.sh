#!/usr/bin/env bash
# Phase 2 verification gate: end-to-end scan of the deliberately vulnerable
# "Acme Notes" fixture. Builds the fixture repo, serves it over a local git
# daemon and HTTP, submits a guest scan (repo + live URL + two staging test
# accounts), follows the SSE stream and asserts that all 19 checks stream a
# result and that every planted flaw is flagged.
#
# Prerequisites: a running API + worker configured for development with
#   SCAN_GIT_BASE_URL=git://172.17.0.1:9418  SSRF_DEV_ALLOW_CIDRS=172.17.0.1/32
# the scanner + auth-sim images, a populated vuln-DB volume, node, git, curl, python3.
# Usage: scripts/e2e-fixture-scan.sh [API_BASE]   (default http://127.0.0.1:8080)
set -euo pipefail
API="${1:-http://127.0.0.1:8080}"
ORIGIN="${E2E_ORIGIN:-http://localhost:3000}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# The address containers use to reach this machine (Linux: docker0 gateway;
# Docker Desktop on Mac/Windows: host.docker.internal's IP).
. "$ROOT/scripts/lib/fixture-host.sh"
GW="${FIXTURE_IP:-$(fixture_host_ip)}"
WORK="$(mktemp -d)"
cleanup() {
  [ -n "${FIX_PID:-}" ] && kill "$FIX_PID" 2>/dev/null || true
  [ -n "${GIT_PID:-}" ] && kill "$GIT_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "==> building fixture repo"
"$ROOT/fixtures/vulnerable-app/build-fixture.sh" "$WORK/acme-notes" >/dev/null
mkdir -p "$WORK/gitroot/fixtures"
git clone -q --mirror "$WORK/acme-notes" "$WORK/gitroot/fixtures/acme-notes.git"

echo "==> serving fixture: git://$GW:9418 and http://$GW:4000"
git daemon --reuseaddr --base-path="$WORK/gitroot" --export-all --listen=0.0.0.0 --port=9418 "$WORK/gitroot" &
GIT_PID=$!
(cd "$WORK/acme-notes" && PORT=4000 exec node server.js) >"$WORK/fixture.log" 2>&1 &
FIX_PID=$!
sleep 2
curl -fsS -o /dev/null "http://127.0.0.1:4000/" || { echo "fixture server did not start on port 4000 (is something else using it?)"; cat "$WORK/fixture.log"; exit 1; }

# Ports 4000 (practice app) and 9418 (git) must be ours. If another program
# (e.g. another project's dev server on Windows) owns them, containers reach
# that program instead and every check is wrong. Check from a container, the
# same way the scanner sees them.
kill -0 "$FIX_PID" 2>/dev/null || { echo "STOPPED: port 4000 is already used by another program. Stop it and retry."; cat "$WORK/fixture.log"; exit 1; }
kill -0 "$GIT_PID" 2>/dev/null || { echo "STOPPED: port 9418 is already used by another program (often an old 'git daemon'). Stop it and retry."; exit 1; }
if ! docker run --rm --entrypoint sh shipgate-scanner-runner:latest -c \
     "curl -fsS --max-time 5 http://$GW:4000/ | grep -q 'Acme Notes' && git ls-remote git://$GW:9418/fixtures/acme-notes.git >/dev/null"; then
  echo "STOPPED: containers reach a different program on $GW port 4000 or 9418, not the practice app."
  echo "         Another program on this computer (for example another project's dev server) is using one of those ports."
  echo "         Windows: in PowerShell run   netstat -ano | findstr \":4000 :9418\""
  echo "         and stop that program (taskkill /PID <number> /F), then run this script again."
  exit 1
fi
echo "    containers reach the practice app and its git repo"

echo "==> submitting guest scan"
BODY=$(cat <<JSON
{"repo":"fixtures/acme-notes","target_url":"http://$GW:4000/",
 "auth":{"login_path":"/login",
         "user_a":{"email":"alice@acme.test","password":"alice-pass-123"},
         "user_b":{"email":"bob@acme.test","password":"bob-pass-123"}}}
JSON
)
RESP=$(curl -fsS -X POST "$API/api/v1/scans/guest" -H 'content-type: application/json' -H "origin: $ORIGIN" -d "$BODY")
SCAN_ID=$(printf '%s' "$RESP" | python3 -c 'import json,sys; print(json.load(sys.stdin)["scan_id"])')
echo "    scan_id=$SCAN_ID"

echo "==> following SSE stream"
curl -fsSN --max-time 900 "$API/api/v1/scans/$SCAN_ID/stream" >"$WORK/sse.txt"
curl -fsS "$API/api/v1/scans/$SCAN_ID" >"$WORK/result.json"

python3 - "$WORK/sse.txt" "$WORK/result.json" <<'PY'
import json, sys
events = [json.loads(l[5:]) for l in open(sys.argv[1]) if l.startswith("data:")]
result = json.load(open(sys.argv[2]))
done = {e["check_key"]: e for e in events if e["type"] == "check_completed"}
started = {e["check_key"] for e in events if e["type"] == "check_started"}
final = [e for e in events if e["type"] in ("scan_completed", "scan_failed")]

for k in sorted(done.values(), key=lambda e: e["check_number"]):
    print(f"  #{k['check_number']:>2} {k['check_key']:<18} {k['status']:<5} {k['severity']:<8} findings={k['finding_count']:<3} running_score={k['running_score']}")

fail = []
if len(done) != 19 or len(started) != 19:
    fail.append(f"expected 19 checks streamed, got {len(started)} started / {len(done)} completed")
for key, e in done.items():
    if key != "full_audit" and e["status"] not in ("fail", "warn"):
        fail.append(f"{key}: planted flaw not flagged (status={e['status']})")
if not final or final[-1]["type"] != "scan_completed" or not final[-1]["launch_blocked"]:
    fail.append(f"scan did not complete with launch_blocked=true: {final}")

titles = [f["title"] for f in result["findings"]]
expect = {
    "BOLA (User B reads User A)": "User B can read User A",
    "slopsquatting (hallucinated npm package)": "does not exist on npm",
    "secret recoverable from deleted file": "still recoverable from git history",
    "hostile-origin CORS reflection": "CORS reflects any origin",
    "exposed .env over HTTP": "publicly downloadable at /.env",
    "unauthenticated admin API": "reachable without logging in",
    "MD5 password hashing": "md5",
    "SQL injection": "SQL injection",
    "unsigned webhook": "webhook route trusts the request",
    "SSRF": "fetches a URL that comes from the request",
    "open redirect": "redirects to a URL taken from the request",
    "fail-open auth": "lets the request through when token verification throws",
    "AI key in the browser": "AI SDK client is created with dangerouslyAllowBrowser",
    "CI script injection": "puts text an outsider controls",
    "secret baked into Docker image": "bakes a secret into the image",
}
for what, needle in expect.items():
    if not any(needle in t for t in titles):
        fail.append(f"missing finding: {what}")

blob = json.dumps(result)
for pii in ("alice@acme.test", "bob@acme.test", "alice-pass-123", "bob-pass-123"):
    if pii in blob:
        fail.append(f"PII stored in findings: {pii}")

s = result["scan"]
print(f"  score={s['score']} grade={s['grade']} launch_blocked={s['launch_blocked']} findings={len(titles)}")
if fail:
    print("FAIL:\n  " + "\n  ".join(fail))
    sys.exit(1)
print("PASS: all 19 checks streamed and every planted flaw was flagged; no PII stored")
PY
