#!/usr/bin/env bash
# Zero-downtime rolling deploy of ShipGate (docs/DEPLOYMENT.md).
#   bash scripts/deploy.sh production      # infra/docker-compose.prod.yml
#   bash scripts/deploy.sh staging         # infra/docker-compose.staging.yml
#
# 1. builds the new images while the old ones keep serving
# 2. applies database migrations (they must be backward compatible: expand
#    first, contract in a later release; see the guide)
# 3. reloads nginx gracefully (config/certificate changes), BEFORE the roll
# 4. for the API and the web app: starts new containers NEXT TO the old ones,
#    waits until they report healthy, gives nginx time to see them, then stops
#    the old ones gracefully: they refuse new connections at once (nginx
#    retries those on a new replica and marks the old one down), finish what
#    is running and exit 15 s later, so users never see an error.
# 5. replaces the worker: the old one finishes running scans first (up to
#    10 minutes); queued scans wait and then run on the new one.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
case "${1:-}" in
  production) OVERLAY=infra/docker-compose.prod.yml ;;
  staging) OVERLAY=infra/docker-compose.staging.yml ;;
  *) echo "usage: bash scripts/deploy.sh production|staging" >&2; exit 2 ;;
esac
C=(docker compose -f infra/docker-compose.yml -f "$OVERLAY")
[ -n "${SHIPGATE_EXTRA_COMPOSE_FILE:-}" ] && C+=(-f "$SHIPGATE_EXTRA_COMPOSE_FILE")
C+=(--env-file .env)
step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
log() { printf '    [%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { printf '\n\033[31mSTOPPED: %s\033[0m\n' "$*"; exit 1; }
DNS_SETTLE=${DNS_SETTLE:-20}   # nginx re-resolves service names every 10 s; wait two rounds

health() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null || echo gone; }

roll() { # roll SERVICE
  local svc=$1 old new n c ok
  mapfile -t old < <("${C[@]}" ps -q "$svc")
  n=${#old[@]}
  [ "$n" -gt 0 ] || { "${C[@]}" up -d --no-deps "$svc"; return; }
  log "$svc: $n running; starting $n new next to them"
  "${C[@]}" up -d --no-deps --no-recreate --scale "$svc=$((n * 2))" "$svc" >/dev/null
  mapfile -t new < <(comm -13 <(printf '%s\n' "${old[@]}" | sort) <("${C[@]}" ps -q "$svc" | sort))
  [ "${#new[@]}" -gt 0 ] || die "$svc: no new containers started"
  for _ in $(seq 1 90); do
    ok=1
    for c in "${new[@]}"; do [ "$(health "$c")" = healthy ] || ok=0; done
    [ "$ok" = 1 ] && break
    sleep 2
  done
  if [ "$ok" != 1 ]; then
    log "$svc: new containers did not become healthy; removing them, old version keeps serving"
    docker rm -f "${new[@]}" >/dev/null
    die "$svc rollout aborted (see: ${C[*]} logs $svc)"
  fi
  log "$svc: new containers healthy; letting nginx pick them up"
  sleep "$DNS_SETTLE"
  # The old containers close their port, finish running requests and stay up
  # for SHUTDOWN_LINGER_SECS (15 s) so nginx marks them down before they go.
  log "$svc: stopping old containers (finish requests, then 15 s linger)"
  docker stop -t 45 "${old[@]}" >/dev/null
  docker rm "${old[@]}" >/dev/null
  # nginx still holds the old addresses (marked down) until its next DNS
  # refresh; let that happen before anything reloads nginx.
  sleep "$DNS_SETTLE"
  log "$svc: old containers stopped"
}

step "1/5 Building new images (the running version keeps serving)"
if [ "${SKIP_BUILD:-}" = 1 ]; then echo "    skipped (SKIP_BUILD=1: images were built or pulled already)"; else "${C[@]}" build api worker web; fi

step "2/5 Database migrations (backward compatible only)"
"${C[@]}" exec -T postgres /usr/local/bin/shipgate-migrate

step "3/5 Reloading nginx (configuration and certificate changes)"
# Before the roll, never during or after it: a reload starts fresh nginx
# workers that forget which old replicas are shutting down.
"${C[@]}" exec -T nginx nginx -t >/dev/null && "${C[@]}" exec -T nginx nginx -s reload
sleep "$DNS_SETTLE"

step "4/5 Rolling the API and the web app"
roll api
roll web

step "5/5 Replacing the worker (running scans finish first)"
"${C[@]}" up -d --no-deps worker
"${C[@]}" ps
printf '\n\033[32mDeployed.\033[0m\n'
