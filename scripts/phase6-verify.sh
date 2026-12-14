#!/usr/bin/env bash
# One-command Phase 6 check: ShipGate audits ShipGate.
# Run from anywhere inside the repo:   bash scripts/phase6-verify.sh
# It: runs the Rust unit tests in a container -> re-runs the Phase 2 check
# (rebuilds images, starts the stack, fixture scan) -> starts STAGING (the same
# stack behind the production nginx edge over HTTPS) -> checks the edge (TLS,
# deny rules, headers, flood limit) -> tries to escape the scan sandbox through
# the filtered Docker API (every attempt must be refused) -> runs ShipGate's own
# 19-point scan on ShipGate's code AND the running staging site, with two test
# accounts for the cross-user test -> requires score >= 98 and no Critical/High
# -> checks API memory -> redeploys staging under traffic: zero failed requests.
# Guide: docs/PHASE6_VERIFICATION.md
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
STAGE=(docker compose -f infra/docker-compose.yml -f infra/docker-compose.staging.yml --env-file .env)
HOST=staging.shipgate.test
EDGE="https://$HOST:8443"
ORIGIN="origin: https://localhost:8443"
JSON="content-type: application/json"
step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[31mSTOPPED: %s\033[0m\n' "$*"; exit 1; }
ok() { printf '    \033[32mok\033[0m  %s\n' "$*"; }
note() { printf '    \033[33mnote\033[0m %s\n' "$*"; }
set_env() { # set_env KEY VALUE  (replace or append)
  if grep -q "^$1=" .env; then sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak; else echo "$1=$2" >> .env; fi
}

WORK="$(mktemp -d)"
cleanup() {
  [ -n "${GIT_PID:-}" ] && kill "$GIT_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

step "A. Rust unit tests (scan policy, config rules, sandbox flags), in a Rust container"
docker info >/dev/null 2>&1 || die "Docker is not running. Open Docker Desktop, wait for 'Engine running', then retry."
echo "    The first run downloads and compiles the Rust crates (5-10 minutes). Later runs reuse them."
# The crate is copied to /work/src, so the rule test's ../../rules is /rules.
docker run --rm \
  -v "$ROOT/apps/api:/src:ro" \
  -v "$ROOT/rules:/rules:ro" \
  -v shipgate-test-cargo:/usr/local/cargo/registry \
  -v shipgate-test-target:/work/target \
  -e SQLX_OFFLINE=true -e CARGO_TERM_COLOR=never -e CARGO_TARGET_DIR=/work/target \
  rust:1.97-slim-bookworm sh -ec '
    mkdir -p /work/src && cd /src && tar --exclude=./target -cf - . | tar -C /work/src -xf - && cd /work/src
    cargo test --locked -q --lib 2>&1 | grep -E "^test result|FAILED|panicked"
  ' | tee "$WORK/cargo.log"
grep -q FAILED "$WORK/cargo.log" && die "a Rust test failed (output above)"
grep -q '^test result: ok' "$WORK/cargo.log" || die "the Rust tests did not run (output above)"
ok "all Rust unit tests pass"

step "B. Phase 2 check again (rebuilds images, starts the stack, fixture scan through the new Docker filter)"
bash scripts/phase2-verify.sh

step "C. Starting STAGING: the same stack behind the production nginx edge, over HTTPS"
. scripts/lib/fixture-host.sh
HOST_IP="$(fixture_host_ip)"
[ -n "$HOST_IP" ] || die "could not work out how containers reach this computer"
if docker info --format '{{.OperatingSystem}}' 2>/dev/null | grep -qi 'docker desktop'; then
  EDGE_BIND=127.0.0.1   # Docker Desktop forwards host.docker.internal to it
else
  EDGE_BIND="$HOST_IP"  # Linux: containers reach the host on the docker0 bridge
fi
set_env EDGE_HOST_IP "$HOST_IP"
set_env EDGE_BIND "$EDGE_BIND"
"${STAGE[@]}" up -d --build
printf 'waiting for the edge'
for _ in $(seq 1 60); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$("${STAGE[@]}" ps -q nginx)" 2>/dev/null)" = healthy ] && break
  printf '.'; sleep 2
done
echo
"${STAGE[@]}" exec -T nginx cat /etc/nginx/tls/ca.crt > "$WORK/ca.crt" || die "the edge did not start. Show its log with: ${STAGE[*]} logs nginx"
c() { curl -s --noproxy '*' --resolve "$HOST:8443:$EDGE_BIND" --resolve "$HOST:8088:$EDGE_BIND" --cacert "$WORK/ca.crt" "$@"; }
[ "$(c -o /dev/null -w '%{http_code}' "$EDGE/")" = 200 ] || die "https://$HOST:8443 did not answer 200 (edge log: ${STAGE[*]} logs nginx)"
ok "staging answers on $EDGE (published on $EDGE_BIND:8443 only)"
docker run --rm --add-host "$HOST:$HOST_IP" -v "$WORK/ca.crt:/ca.crt:ro" --entrypoint curl \
  shipgate-scanner-runner:latest -s -o /dev/null --cacert /ca.crt "$EDGE/" \
  || die "a scan sandbox cannot reach $EDGE (via $HOST_IP). Paste this output into the chat."
ok "scan sandboxes reach staging the way they reach a real site"

step "D. The nginx edge (TLS, deny rules, headers, flood limit)"
c -o /dev/null --tlsv1.3 "$EDGE/" || die "TLS 1.3 handshake failed"
ok "TLS 1.3 works"
if c -o /dev/null --tls-max 1.1 "$EDGE/" 2>/dev/null; then die "the edge accepted TLS 1.1"; fi
ok "TLS 1.0/1.1 refused"
[ "$(c -o /dev/null -w '%{http_code}' "http://$HOST:8088/x")" = 301 ] || die "plain HTTP is not redirected to HTTPS"
ok "plain HTTP redirects to HTTPS"
for p in /.env /.env.local /.env.production /.git/config /.git/HEAD /.svn/entries /.DS_Store \
         /static/app.js.map /_next/static/chunks/main.js.map /dump.sql /db.sqlite /backup.zip \
         /site.tar.gz /config.yml /id_rsa.pem /index.php~ /backups/ /wp-login.php; do
  code="$(c -o /dev/null -w '%{http_code}' "$EDGE$p")"
  [ "$code" = 404 ] || die "$p answered $code, expected 404"
done
ok "secret files, git data, source maps, dumps and backups all return 404"
H="$(c -sI "$EDGE/")"
for h in strict-transport-security content-security-policy x-frame-options x-content-type-options referrer-policy; do
  echo "$H" | grep -qi "^$h:" || die "header $h missing on /"
done
echo "$H" | grep -qi '^x-powered-by' && die "x-powered-by is exposed"
ok "security headers present (HSTS, nonce CSP, frame, sniff, referrer); no x-powered-by"
[ "$(c -o /dev/null -w '%{http_code}' "$EDGE/api/v1/me")" = 401 ] || die "/api/v1/me without a session did not return 401"
ok "API is served through the edge and refuses anonymous access (401)"
got429=""
for i in $(seq 1 25); do [ "$(c -o /dev/null -w '%{http_code}' "$EDGE/")" = 429 ] && { got429=$i; break; }; done
[ -n "$got429" ] || die "25 rapid page loads were never limited"
ok "a page flood is answered with 429 after $got429 requests"
sleep 3

step "E. Escape attempts through the filtered Docker API (all must be refused)"
docker image inspect docker:27-cli >/dev/null 2>&1 || docker pull -q docker:27-cli >/dev/null
NET="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$("${STAGE[@]}" ps -q docker-proxy)" | tr ' ' '\n' | grep dockerapi)"
[ -n "$NET" ] || die "the docker-proxy is not on its private network"
docker run --rm --network "$NET" -e DOCKER_HOST=tcp://docker-proxy:2375 --entrypoint sh docker:27-cli -c '
  SAFE="--label shipgate.sandbox=1 --memory 128m --memory-swap 128m --pids-limit 64 --read-only --cap-drop ALL --security-opt no-new-privileges"
  IMG=shipgate-scanner-runner:latest
  fail=0
  t() { want=$1; label=$2; shift 2
    if "$@" >/dev/null 2>&1; then got=allowed; else got=refused; fi
    if [ "$got" = "$want" ]; then printf "    ok  %-9s %s\n" "$got" "$label"; else printf "    FAIL %s (expected %s): %s\n" "$got" "$want" "$label"; fail=1; fi; }
  t allowed "a normal scan sandbox"            docker run --rm --name sg-verify-ok $SAFE --network none --entrypoint true $IMG
  t refused "privileged container"             docker run --rm --name sg-verify-1 $SAFE --privileged --entrypoint true $IMG
  t refused "mount the host disk (-v /:/host)" docker run --rm --name sg-verify-2 $SAFE -v /:/host --entrypoint true $IMG
  t refused "bind mount"                       docker run --rm --name sg-verify-3 $SAFE --mount type=bind,source=/etc,target=/h --entrypoint true $IMG
  t refused "host network"                     docker run --rm --name sg-verify-4 $SAFE --network host --entrypoint true $IMG
  t refused "host process namespace"           docker run --rm --name sg-verify-5 $SAFE --pid host --entrypoint true $IMG
  t refused "extra capability SYS_ADMIN"       docker run --rm --name sg-verify-6 $SAFE --cap-add SYS_ADMIN --entrypoint true $IMG
  t refused "seccomp disabled"                 docker run --rm --name sg-verify-7 $SAFE --security-opt seccomp=unconfined --entrypoint true $IMG
  t refused "mount the database volume"        docker run --rm --name sg-verify-8 $SAFE --mount type=volume,source=shipgate_pgdata,target=/pg --entrypoint true $IMG
  t refused "any other image"                  docker run --rm --name sg-verify-9 $SAFE --entrypoint true docker:27-cli
  t refused "no memory/pids limits"            docker run --rm --name sg-verify-10 --label shipgate.sandbox=1 --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint true $IMG
  t refused "join the app network"             docker run --rm --name sg-verify-11 $SAFE --network shipgate_default --entrypoint true $IMG
  t refused "publish a port"                   docker run --rm --name sg-verify-12 $SAFE -p 9999:80 --entrypoint true $IMG
  t refused "host-path volume (driver opts)"   docker volume create --driver local --opt type=none --opt o=bind --opt device=/ sg-verify-evil
  t refused "list containers"                  docker ps
  t refused "read another container (secrets)" docker inspect shipgate-api-1
  t refused "exec into a container"            docker exec shipgate-postgres-1 true
  t refused "pull an image"                    docker pull alpine:3
  t refused "delete a ShipGate container"      docker rm -f shipgate-api-1
  exit $fail
' || die "the Docker filter let something through (FAIL lines above)"
ok "only sandbox-shaped containers can start; every escape attempt was refused"

step "F. ShipGate scans ShipGate: its code and the running staging site, all 19 checks"
"${STAGE[@]}" exec -T valkey sh -c 'for p in guest_scan login register; do valkey-cli -a "$REDIS_PASSWORD" --no-auth-warning --scan --pattern "sg:rl:$p:*" | while read -r k; do valkey-cli -a "$REDIS_PASSWORD" --no-auth-warning DEL "$k" >/dev/null; done; done' || true
mkdir -p "$WORK/gitroot/self"
git clone -q --mirror "$ROOT" "$WORK/gitroot/self/shipgate.git"
git daemon --reuseaddr --base-path="$WORK/gitroot" --export-all --listen=0.0.0.0 --port=9418 "$WORK/gitroot" &
GIT_PID=$!
sleep 1
kill -0 "$GIT_PID" 2>/dev/null || die "port 9418 is already used by another program (often an old 'git daemon'). Run: pkill -f 'git daemon', then retry."
echo "    serving this checkout ($(git rev-parse --abbrev-ref HEAD) @ $(git rev-parse --short HEAD)) to the scanner"

# Two throwaway staging accounts for the cross-user (BOLA) replay.
RUN="$(openssl rand -hex 4)"
PA="$(openssl rand -base64 18)"; PB="$(openssl rand -base64 18)"
for u in a b; do
  pw="$PA"; [ "$u" = b ] && pw="$PB"
  code="$(c -o /dev/null -w '%{http_code}' -X POST "$EDGE/api/v1/auth/register" -H "$ORIGIN" -H "$JSON" \
    -d "{\"email\":\"verify-$RUN-$u@shipgate.test\",\"password\":\"$pw\",\"name\":\"Verify $u\"}")"
  [ "$code" = 201 ] || die "could not create staging test account $u (HTTP $code)"
done
ok "created two staging test accounts for the cross-user test"

BODY="$(printf '{"repo":"self/shipgate","target_url":"%s","auth":{"login_path":"/auth/signin","user_a":{"email":"verify-%s-a@shipgate.test","password":"%s"},"user_b":{"email":"verify-%s-b@shipgate.test","password":"%s"}}}' "$EDGE" "$RUN" "$PA" "$RUN" "$PB")"
SCAN_ID="$(c -X POST "$EDGE/api/v1/scans/guest" -H "$ORIGIN" -H "$JSON" -d "$BODY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["scan_id"])')" \
  || die "the scan could not be started"
echo "    scan $SCAN_ID started (usually 1-3 minutes)"
for _ in $(seq 1 90); do
  c "$EDGE/api/v1/scans/$SCAN_ID" -H "$ORIGIN" > "$WORK/scan.json"
  st="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["scan"]["status"])' "$WORK/scan.json" 2>/dev/null || true)"
  [ "$st" = completed ] || [ "$st" = failed ] && break
  printf '.'; sleep 10
done
echo
timeout 15 curl -sN --noproxy '*' --resolve "$HOST:8443:$EDGE_BIND" --cacert "$WORK/ca.crt" -H "$ORIGIN" \
  "$EDGE/api/v1/scans/$SCAN_ID/stream" > "$WORK/stream.txt" 2>/dev/null || true
python3 - "$WORK/scan.json" "$WORK/stream.txt" <<'PY' || die "ShipGate did not pass its own audit (details above)"
import json, sys
d = json.load(open(sys.argv[1])); s = d["scan"]
print(f"    status {s['status']}  score {s.get('score')}  grade {s.get('grade')}  launch_blocked {s.get('launch_blocked')}")
bad = []
for f in d["findings"]:
    mark = "pass" if f["status"] == "pass" else f"{f['status']} {f['severity']}"
    print(f"      {f.get('check_number', '?'):>2}. {f['check_key']:<18} {mark:<14} {f['title'][:70]}")
    if f["status"] in ("fail", "warn") and f["severity"] in ("critical", "high"):
        bad.append(f["title"])
steps = []
for line in open(sys.argv[2], errors="ignore"):
    if line.startswith("data:"):
        try:
            e = json.loads(line[5:])
        except ValueError:
            continue
        if e.get("check_key") == "access_control" and "step " in e.get("line", ""):
            steps.append(e["line"])
for l in steps:
    print("      cross-user test: " + l[:120])
ok = (s["status"] == "completed" and (s.get("score") or 0) >= 98 and s.get("launch_blocked") is False and not bad)
if not any("user_b_cross_tenant_replay: ran" in l for l in steps):
    print("    note: the cross-user step did not run (see the step lines above)")
    ok = False
sys.exit(0 if ok else 1)
PY
ok "score >= 98 (A+), launch not blocked, zero Critical/High findings, cross-user test ran"

step "G. Resource use"
MEM="$(docker stats --no-stream --format '{{.MemUsage}}' "$("${STAGE[@]}" ps -q api)" | cut -d/ -f1 | tr -d ' ')"
echo "    API memory right now: $MEM (limit for idle: 50 MB)"
python3 -c 'import re,sys; v=sys.argv[1]; n=float(re.sub(r"[^0-9.]","",v)); u=re.sub(r"[0-9. ]","",v); mb=n/1024 if u.startswith("KiB") else n*1024 if u.startswith("GiB") else n; sys.exit(0 if mb < 50 else 1)' "$MEM" \
  || die "the API uses more than 50 MB"
ok "API idle memory under 50 MB"

step "H. Zero-downtime deploy: redeploy staging while it is being used (about 3 minutes)"
LOAD="$WORK/load.txt"; : > "$LOAD"
hit() { while [ ! -e "$WORK/load.stop" ]; do
  echo "$(c -o /dev/null -w '%{http_code}' --max-time 10 "$EDGE$1") $1" >> "$LOAD"; sleep "$2"; done; }
hit / 0.5 & L1=$!; hit /auth/signin 0.5 & L2=$!; hit /api/v1/me 0.2 & L3=$!
SKIP_BUILD=1 bash scripts/deploy.sh staging 2>&1 | grep -E '\] (api|web):|STOPPED|Deployed' \
  || { touch "$WORK/load.stop"; die "the deploy script failed (run it alone: SKIP_BUILD=1 bash scripts/deploy.sh staging)"; }
touch "$WORK/load.stop"; wait "$L1" "$L2" "$L3" 2>/dev/null || true
TOTAL="$(wc -l < "$LOAD" | tr -d ' ')"
BAD="$(grep -cvE '^(200|401) ' "$LOAD" || true)"
echo "    $TOTAL requests during the deploy, $BAD failed"
[ "$TOTAL" -gt 300 ] || die "too few requests were made during the deploy ($TOTAL)"
[ "$BAD" = 0 ] || { grep -vE '^(200|401) ' "$LOAD" | sort | uniq -c; die "some requests failed during the deploy (above)"; }
ok "API and web app replaced with zero failed requests"

printf '\n\033[32mPHASE 6 CHECKS PASSED.\033[0m\n'
echo "Staging stays running. Open https://localhost:8443 in your browser"
echo "(it warns once because the staging certificate comes from a private test CA)."
echo "Stop it with: ${STAGE[*]} down"
