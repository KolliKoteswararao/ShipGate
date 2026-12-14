# Phase 2 verification gate: scan engine

New to Docker or on Windows? Follow [PHASE2_WINDOWS_GUIDE.md](PHASE2_WINDOWS_GUIDE.md): one command (`bash scripts/phase2-verify.sh`) does all of the steps below.

Run from the repository root, on top of a working Phase 1 setup (`.env` filled, see
[PHASE1_VERIFICATION.md](PHASE1_VERIFICATION.md)). Needs Docker with Compose v2, Rust 1.85+,
Node 22+, git, curl and python3.

## What Phase 2 adds

| Piece | Where |
|---|---|
| Scanner sandbox image: gitleaks 8.30.1, opengrep 2.1.0, osv-scanner 2.7.1, trivy 0.77.0, nuclei 3.11.1, repomix 1.19.0. Every binary is pinned by version and sha256. Runs as uid 10001 on a read-only root. | `workers/scanner-runner/` |
| 35 original opengrep rules, each tagged with `shipgate_check`. ShipGate never uses Semgrep Registry rules or CodeQL. | `rules/opengrep/` |
| 2 original nuclei templates (exposed files, unauthenticated admin) | `rules/nuclei/` |
| gitleaks config for customer repos, passed with `--config` so a repo can't disable rules | `rules/gitleaks/scan.toml` |
| 6-step two-user BOLA/IDOR/RLS simulator (Playwright, browser locked to the target origin, redacted proof) | `workers/auth-sim-worker/` |
| Docker sandbox: `--rm`, `--network none` for static scans, 512 MB with no swap, 1 CPU, 120 s timeout then kill, `--read-only`, `--cap-drop ALL`, `no-new-privileges` | `apps/api/src/engine/docker_sandbox.rs` |
| Parallel orchestrator for the 19 checks. Uses `tokio::task::JoinSet`, and each heavy scanner runs at most once per scan through shared `OnceCell` artifacts. | `apps/api/src/engine/orchestrator.rs` |
| Parsers and check logic for all 19 checks | `apps/api/src/engine/{scanners,live}.rs`, `engine/checks/` |
| Slopsquatting verifier against the live npm, PyPI and crates.io registries. A missing package is a high fail; a package under 14 days old is a warning. | `apps/api/src/engine/registry.rs` |
| Weighted Ship-Readiness score. Fails deduct 20/10/4/1 points for critical/high/medium/low, and any critical blocks launch. | `apps/api/src/engine/scoring.rs` |
| Redis Streams events and the SSE endpoint `GET /api/v1/scans/{id}/stream`, with replay through `Last-Event-ID` | `engine/events.rs`, `routes/scans.rs` |
| Durable Valkey queue and worker process (`SHIPGATE_MODE=worker`). Staging test credentials are sealed with AES-256-GCM and never stored in Postgres. | `engine/queue.rs`, `main.rs` |
| `scans.requested_by`, the findings DELETE policy, and SECURITY DEFINER access helpers | `migrations/0002_scan_engine.sql` |
| Deliberately vulnerable fixture app with one planted flaw per check | `fixtures/vulnerable-app/` |

### Endpoints

| Method and path | Auth | Rate limit |
|---|---|---|
| `POST /api/v1/scans/guest` `{target_url?, repo?, auth?}` | none | 3/hour per IP |
| `POST /api/v1/scans` `{org_id, project_id?, target_url?, repo?, auth?}` | org member | 20/hour |
| `GET /api/v1/scans/{id}` | guest id capability, or org member | 120/min |
| `GET /api/v1/scans/{id}/stream` (SSE) | same | 30/5 min |
| `POST /api/v1/scans/{id}/reverify/{check_key}` `{auth?}` | org member | 20/hour |

Unknown scans, and scans of other tenants, return 404 rather than 403.

SSE events, in order: `scan_started`, then for each check `check_started` → `telemetry_log`* → `check_completed`, which carries `check_number`, `status`, `severity`, `finding_id` and `running_score`. The stream ends with `scan_completed` or `scan_failed`.

## 1. Apply migration 0002

```bash
docker compose -f infra/docker-compose.yml --env-file .env up -d postgres valkey
docker compose -f infra/docker-compose.yml --env-file .env exec postgres /usr/local/bin/shipgate-migrate
# -> "applying 0002_scan_engine.sql", then "migrations up to date"
```

## 2. Build the sandbox images and fill the offline vuln-DB volume

```bash
docker build -f workers/scanner-runner/Dockerfile -t shipgate-scanner-runner:latest .
docker build -f workers/auth-sim-worker/Dockerfile -t shipgate-auth-sim:latest .
docker run --rm --network none --read-only --tmpfs /tmp shipgate-scanner-runner:latest   # prints all 5 scanner versions

docker volume create shipgate-vulndb
docker run --rm --user 0 -v shipgate-vulndb:/db shipgate-scanner-runner:latest chown 10001:10001 /db
docker run --rm -v shipgate-vulndb:/db shipgate-scanner-runner:latest /opt/shipgate/bin/refresh-vulndb.sh
# -> "vulndb refreshed". The worker repeats this every 24 h; scans read /db read-only with --network none.
```

## 3. Static gates

```bash
cd apps/api
cargo fmt --check && cargo clippy --all-targets -- -D warnings
set -a; . ../../.env; set +a
export DATABASE_URL="postgres://shipgate_app:${SHIPGATE_APP_DB_PASSWORD}@127.0.0.1:5432/shipgate?sslmode=require"  # Postgres only accepts TLS since Phase 6
cargo test           # 59 unit tests + 8 cross-tenant RLS tests, all green
cargo audit          # exit 0
cd ../../workers/auth-sim-worker && npm ci && npm run typecheck && npm audit   # 0 vulnerabilities
cd ../..
```

Unit tests cover:
- sandbox argv: offline, capped, unprivileged, and rejecting injection
- scanner parsers (secrets are never kept, and neither are commit authors)
- osv/trivy merge
- score bands and the launch blocker
- client-side key detection, Supabase detection and cookie flags
- strict repo, package-name and login-path validation
- sealed credentials, bound to the scan id
- production refusal of dev-only sandbox overrides

The RLS tests prove that one org cannot read, resolve or delete another org's scan or findings. They also prove that a guest scan id never opens another scan.

## 4. The gate: end-to-end scan of the vulnerable fixture

Point the API and worker at a local fixture. These settings are development only, and the API refuses them when `APP_ENV=production`:

```bash
GW=$(docker network inspect bridge -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}')   # usually 172.17.0.1
cat >> .env <<EOF
SCAN_GIT_BASE_URL=git://$GW:9418
SSRF_DEV_ALLOW_CIDRS=$GW/32
DOCKER_GID=$(stat -c %g /var/run/docker.sock)
EOF
docker compose -f infra/docker-compose.yml --env-file .env up -d --build api worker
scripts/e2e-fixture-scan.sh http://127.0.0.1:8080
```

The script does the following:
1. Builds the fixture repo, with real git history and a feature branch.
2. Serves the repo over `git daemon` and the app over HTTP.
3. Submits a guest scan with the repo, the live URL and two staging test accounts.
4. Follows the SSE stream.
5. Asserts that all 19 checks stream a result, that every planted flaw is flagged, that the scan ends `launch_blocked=true`, and that no email or password reached the stored findings.

Expected output (counts can vary slightly with vulnerability-DB updates):

```
  # 1 api_keys           fail  critical findings=7
  # 2 env_vars           fail  critical findings=3
  # 3 admin_routes       fail  critical findings=3
  # 4 authentication     fail  critical findings=5
  # 5 access_control     fail  critical findings=3   (User B reads User A's note; anonymous read too)
  # 6 form_sanitization  warn  medium   findings=4
  # 7 xss_protection     fail  high     findings=3
  # 8 rate_limiting      fail  high     findings=2
  # 9 api_endpoints      fail  high     findings=4
  #10 cors_settings      fail  critical findings=3
  #11 security_headers   fail  high     findings=8
  #12 debug_mode         fail  high     findings=4
  #13 dependencies       fail  high     findings=4   (lodash/jsonwebtoken/express CVEs + hallucinated package)
  #14 unused_bloat       fail  medium   findings=5
  #15 exposed_files      fail  critical findings=3   (/.env, /.git/HEAD, /.git/config)
  #16 database_security  fail  critical findings=4
  #17 password_hashing   fail  critical findings=5
  #18 git_secrets        fail  critical findings=3   (GitHub token deleted in commit 2 still in history)
  #19 full_audit         fail  info     findings=1
  score=0 grade=F launch_blocked=True
PASS: all 19 checks streamed and every planted flaw was flagged; no PII stored
```

Watch a stream by hand:

```bash
curl -N http://127.0.0.1:8080/api/v1/scans/<scan_id>/stream
curl -s http://127.0.0.1:8080/api/v1/scans/<scan_id> | python3 -m json.tool | head -60
```

After the scan, check that nothing is left behind:

```bash
docker ps -a --filter label=shipgate.sandbox=1 -q | wc -l    # 0: every sandbox container destroyed
docker volume ls -q | grep -c '^sg-scan-' || true             # 0: the cloned code is gone
```

## Security notes for this phase

- **No customer code is ever executed.**
  - The clone runs with hooks off (`core.hooksPath=/dev/null`), no submodules, no LFS filters and `core.symlinks=false`.
  - The `file://` and `ext::` transports are disabled.
  - Every scanner mounts the workspace read-only with `--network none`.
  - Nothing runs `npm install` or builds anything.
- **Live probes come from the API process through the SSRF-pinned client.** Probes are GET, HEAD and OPTIONS, plus one GraphQL introspection POST. Nuclei and the browser run in containers with only the vetted host in `/etc/hosts` and an unusable DNS server. The browser also aborts every request that leaves the target origin.
- **Secrets and PII in findings.**
  - Secrets are reduced to their public type prefix (`sk_live_…[24 chars redacted]`). History findings compare sha256 digests, never values.
  - Commit authors and emails are dropped.
  - auth-sim proofs keep only status codes, body hashes and the JSON shape with ids.
- **Guest scan results** are currently returned in full. The Phase 4 paywall will redact file/line detail for unpaid scans.
- **`osv-scanner` stays inside the 512 MB cap** through `GOMEMLIMIT=400MiB GOGC=50`, because the offline DB is large. Chromium (auth-sim) gets 1 GB.
- **The worker needs the Docker socket**, which is root-equivalent on the host. It is a separate service with no ports. Phase 6 replaces it with a filtered socket proxy, a rootless or gVisor runtime, and an egress firewall for the live-probe containers.
