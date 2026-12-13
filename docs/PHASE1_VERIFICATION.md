# Phase 1 verification gate

Run from the repository root. Needs Docker (with Compose v2), Rust 1.85+, Node 22+, and `openssl`.

## 1. Configure secrets

```bash
cp .env.example .env
for v in POSTGRES_PASSWORD SHIPGATE_APP_DB_PASSWORD REDIS_PASSWORD; do
  sed -i.bak "s|^$v=$|$v=$(openssl rand -hex 24)|" .env; done
sed -i.bak "s|^JWT_SIGNING_SECRET=$|JWT_SIGNING_SECRET=$(openssl rand -hex 48)|" .env
sed -i.bak "s|^ENCRYPTION_MASTER_KEY=$|ENCRYPTION_MASTER_KEY=$(openssl rand -base64 32)|" .env
sed -i.bak "s|^ADMIN_ROUTE_PREFIX=$|ADMIN_ROUTE_PREFIX=/_ops_$(openssl rand -hex 6)|" .env
sed -i.bak "s|^ADMIN_IP_ALLOWLIST=$|ADMIN_IP_ALLOWLIST=127.0.0.1/32,172.16.0.0/12|" .env
rm .env.bak
```

## 2. Start the stack (Postgres 16, Valkey 7, API, web)

```bash
docker compose -f infra/docker-compose.yml --env-file .env up -d --build
docker compose -f infra/docker-compose.yml --env-file .env ps        # postgres/valkey healthy, api/web up
docker compose -f infra/docker-compose.yml --env-file .env logs postgres | grep -E "applying|password set"
curl -s http://localhost:8080/healthz                                 # {"status":"ok"}
```

## 3. The gate: `cargo test` (SSRF, Argon2id, AES-256-GCM, cross-tenant RLS)

```bash
set -a; . ./.env; set +a
cd apps/api
export DATABASE_URL="postgres://shipgate_app:${SHIPGATE_APP_DB_PASSWORD}@localhost:5432/shipgate"
SQLX_OFFLINE=true cargo test --locked
# Expect: 29 unit tests + 7 RLS integration tests, 0 failed.
SQLX_OFFLINE=true cargo test --locked ssrf        # SSRF blocking only
SQLX_OFFLINE=true cargo test --locked argon2id    # Argon2id only
SQLX_OFFLINE=true cargo test --locked aes_gcm     # AES-256-GCM only
SQLX_OFFLINE=true cargo test --locked --test rls_isolation   # Org B cannot read/write Org A
cd ../..
```

The RLS tests fail loudly (never skip) if `DATABASE_URL` is missing or points at a superuser/BYPASSRLS role.

## 4. Hygiene checks

```bash
(cd apps/api && cargo fmt --check && SQLX_OFFLINE=true cargo clippy --all-targets -- -D warnings)
(cd apps/api && cargo install cargo-audit --locked && cargo audit)   # 0 vulnerabilities (2 documented lockfile-only ignores)
(cd apps/web && npm ci && npm run typecheck && npm run build && npm audit)   # 0 vulnerabilities
docker run --rm -v "$PWD:/repo:ro" zricethezav/gitleaks:latest git /repo --config /repo/.gitleaks.toml --redact   # no leaks found
```

## 5. Live API behaviour (security controls)

```bash
API=http://localhost:8080; O='-H Origin:http://localhost:3000'; J='-H Content-Type:application/json'

# Security headers on every response
curl -sI $API/healthz | grep -iE "strict-transport|content-security|x-frame|nosniff|referrer|permissions"

# Register -> HttpOnly + Secure cookies, no tokens in the body
curl -s -c /tmp/sg $O $J -d '{"email":"alice@example.com","password":"Correct-Horse-9-Battery"}' $API/api/v1/auth/register
grep sg_ /tmp/sg                       # both cookies prefixed #HttpOnly_, secure column TRUE
curl -s -b /tmp/sg $API/api/v1/me      # user + personal org (owner)

# Refresh rotation + reuse detection (old token replayed after 5s revokes the whole family)
cp /tmp/sg /tmp/sg_old
curl -s -o /dev/null -w "%{http_code}\n" -b /tmp/sg -c /tmp/sg $O -X POST $API/api/v1/auth/refresh   # 200
sleep 6
curl -s -w " %{http_code}\n" -b /tmp/sg_old $O -X POST $API/api/v1/auth/refresh                     # 401
curl -s -o /dev/null -w "%{http_code}\n" -b /tmp/sg $API/api/v1/me                                    # 401 (family revoked)

# CSRF + CORS: hostile origin
curl -s -w " %{http_code}\n" -H Origin:https://evil-audit.example $J -d '{"email":"a@b.co","password":"x"}' $API/api/v1/auth/login   # 403
curl -si -X OPTIONS -H Origin:https://evil-audit.example -H 'Access-Control-Request-Method: POST' $API/api/v1/auth/login | grep -i allow-origin || echo "no ACAO: OK"

# Rate limit: login 5 per 15 min per IP -> 6th is 429 with Retry-After
for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w "%{http_code} " $O $J -d '{"email":"alice@example.com","password":"Wrong-Password-1"}' $API/api/v1/auth/login; done; echo

# Opaque errors, strict content type, no default admin paths
curl -s -w " %{http_code}\n" -H 'Content-Type: text/plain' -d x $API/api/v1/auth/register   # 415
curl -s -w " %{http_code}\n" $API/admin                                                    # 404
curl -s -w " %{http_code}\n" "$API$ADMIN_ROUTE_PREFIX/metrics"                             # 404 (no superadmin session)

# Hidden admin: promote, log in again, read metrics
docker compose -f infra/docker-compose.yml --env-file .env exec postgres \
  psql -U postgres -d shipgate -c "UPDATE users SET role='superadmin' WHERE email='alice@example.com'"
docker compose -f infra/docker-compose.yml --env-file .env exec valkey sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" valkey-cli --scan --pattern "sg:rl:login:*" | xargs -r env REDISCLI_AUTH="$REDIS_PASSWORD" valkey-cli del'
curl -s -c /tmp/sg $O $J -d '{"email":"alice@example.com","password":"Correct-Horse-9-Battery"}' $API/api/v1/auth/login >/dev/null
curl -s -b /tmp/sg "$API$ADMIN_ROUTE_PREFIX/metrics"   # 200 JSON from the docker host (allowlisted)

# Memory budget (< 50 MB idle)
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' | grep api

# Web: nonce CSP and deny rules
curl -sI http://localhost:3000/ | grep -i content-security-policy
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:3000/.env     # 404
```

## 6. Tear down

```bash
docker compose -f infra/docker-compose.yml --env-file .env down -v
```
