#!/usr/bin/env bash
# One-command Phase 2 check for people new to Docker.
# Run from anywhere inside the repo:   bash scripts/phase2-verify.sh
# It: checks prerequisites -> creates .env with fresh random secrets (first run
# only) -> builds the scanner images -> downloads the vulnerability databases
# -> starts the stack -> applies migrations -> runs the end-to-end fixture scan.
# Safe to run again; finished steps are skipped or repeated harmlessly.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
COMPOSE=(docker compose -f infra/docker-compose.yml --env-file .env)
step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[31mSTOPPED: %s\033[0m\n' "$*"; exit 1; }

step "1/8 Checking the tools this needs"
for t in docker git node curl python3 openssl; do
  command -v "$t" >/dev/null || die "'$t' is not installed. See docs/PHASE2_WINDOWS_GUIDE.md, step 3."
done
docker info >/dev/null 2>&1 || die "Docker is not running. Open Docker Desktop, wait for 'Engine running', then retry."
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing (it ships with Docker Desktop)."
echo "all tools found"

step "2/8 Preparing settings (.env)"
if [ ! -f .env ]; then
  cp .env.example .env
  for v in POSTGRES_PASSWORD SHIPGATE_APP_DB_PASSWORD REDIS_PASSWORD; do
    sed -i.bak "s|^$v=$|$v=$(openssl rand -hex 24)|" .env
  done
  sed -i.bak "s|^JWT_SIGNING_SECRET=$|JWT_SIGNING_SECRET=$(openssl rand -hex 48)|" .env
  sed -i.bak "s|^ENCRYPTION_MASTER_KEY=$|ENCRYPTION_MASTER_KEY=$(openssl rand -base64 32)|" .env
  sed -i.bak "s|^ADMIN_ROUTE_PREFIX=$|ADMIN_ROUTE_PREFIX=/_ops_$(openssl rand -hex 6)|" .env
  rm -f .env.bak
  echo "created .env with new random secrets (it is git-ignored; never commit it)"
else
  echo ".env already exists; keeping your secrets"
fi
set_env() { # set_env KEY VALUE  (replace or append)
  if grep -q "^$1=" .env; then sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak; else echo "$1=$2" >> .env; fi
}

step "3/8 Building the scanner images (first time: 5-15 minutes)"
docker build -q -f workers/scanner-runner/Dockerfile -t shipgate-scanner-runner:latest . >/dev/null
docker build -q -f workers/auth-sim-worker/Dockerfile -t shipgate-auth-sim:latest . >/dev/null
docker run --rm --network none --read-only --tmpfs /tmp shipgate-scanner-runner:latest | sed 's/^/    /'

step "4/8 Local test settings (development only)"
. scripts/lib/fixture-host.sh
HOST_IP="$(fixture_host_ip)"
[ -n "$HOST_IP" ] || die "could not work out how containers reach this computer"
SOCK_GID="$(docker run --rm -v /var/run/docker.sock:/s --entrypoint stat shipgate-scanner-runner:latest -c %g /s)"
set_env APP_ENV development
set_env SCAN_GIT_BASE_URL "git://$HOST_IP:9418"
set_env SSRF_DEV_ALLOW_CIDRS "$HOST_IP/32"
set_env DOCKER_GID "$SOCK_GID"
echo "containers reach this computer at $HOST_IP; docker socket group $SOCK_GID"

step "5/8 Downloading vulnerability databases (first time: ~2 GB, 5-20 minutes)"
docker volume create shipgate-vulndb >/dev/null
docker run --rm --user 0 -v shipgate-vulndb:/db --entrypoint chown shipgate-scanner-runner:latest 10001:10001 /db
if docker run --rm -v shipgate-vulndb:/db --entrypoint test shipgate-scanner-runner:latest -f /db/refreshed_at; then
  echo "already downloaded (the worker refreshes it daily)"
else
  docker run --rm -v shipgate-vulndb:/db shipgate-scanner-runner:latest /opt/shipgate/bin/refresh-vulndb.sh
fi

step "6/8 Starting ShipGate (database, cache, API, worker, web)"
"${COMPOSE[@]}" up -d --build
# Always restart the worker so it picks up the current Docker socket and group
# (a long-running worker can keep a stale one after Docker Desktop restarts).
"${COMPOSE[@]}" up -d --no-deps --force-recreate worker
printf 'waiting for the API'
for _ in $(seq 1 90); do
  curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1 && break
  printf '.'; sleep 2
done
echo
curl -fsS http://127.0.0.1:8080/healthz >/dev/null || die "API did not start. Show its log with: docker compose -f infra/docker-compose.yml --env-file .env logs api"

echo "checking the worker can start scan sandboxes (through the filtered docker-proxy)"
PROBE="sg-preflight-$$"
worker_docker() { "${COMPOSE[@]}" exec -T worker docker "$@" 2>&1; }
if ! OUT="$(worker_docker volume create "$PROBE")" \
   || ! OUT="$(worker_docker run --rm --name "$PROBE" --label shipgate.sandbox=1 \
                 --memory 128m --memory-swap 128m --pids-limit 64 --network none --read-only \
                 --cap-drop ALL --security-opt no-new-privileges \
                 --mount "type=volume,source=$PROBE,target=/work" \
                 --entrypoint true shipgate-scanner-runner:latest)"; then
  worker_docker volume rm --force "$PROBE" >/dev/null || true
  echo
  echo "STOPPED: the worker cannot use Docker, so every repo check would be skipped."
  echo "Docker said:"
  echo "$OUT" | sed 's/^/    /'
  echo "Socket group in .env: $(grep '^DOCKER_GID=' .env | cut -d= -f2)   socket group seen by containers: $SOCK_GID"
  echo "Paste everything above into the chat."
  exit 1
fi
worker_docker volume rm --force "$PROBE" >/dev/null || true
echo "    worker can start scan sandboxes"

step "7/8 Applying database migrations"
"${COMPOSE[@]}" exec -T postgres /usr/local/bin/shipgate-migrate

step "8/8 End-to-end scan of the deliberately vulnerable app"
# Test convenience: reset the guest-scan limit (3/hour per IP) so re-runs work.
"${COMPOSE[@]}" exec -T valkey sh -c 'valkey-cli -a "$REDIS_PASSWORD" --no-auth-warning --scan --pattern "sg:rl:guest_scan:*" | while read -r k; do valkey-cli -a "$REDIS_PASSWORD" --no-auth-warning DEL "$k" >/dev/null; done' || true
FIXTURE_IP="$HOST_IP" bash scripts/e2e-fixture-scan.sh http://127.0.0.1:8080
