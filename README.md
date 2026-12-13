# ShipGate

Pre-launch security audits, live auth/database verification and verified Auto-Fix PRs for AI-built web apps.

**Status: Phase 1 complete** (monorepo, PostgreSQL RLS schema, hardened Rust API core). Phases 2–6 follow the master spec.

## Layout

```
apps/api/                 Rust axum API (config, auth, RLS helper, crypto, middleware)
  src/config.rs           fail-fast env validation
  src/db/mod.rs           pool + with_tenant_tx (transaction-local RLS context)
  src/db/queries/         compile-time checked SQLx queries
  src/middleware/         auth/CSRF, rbac + hidden admin guard, rate_limit, security_headers, ssrf_guard
  src/routes/             auth (Argon2id, refresh rotation, GitHub OAuth PKCE), admin, health
  src/crypto.rs           AES-256-GCM envelope encryption, HKDF, HMAC
  src/password.rs         Argon2id (m=65536, t=3, p=4)
  src/tokens.rs           JWT, refresh tokens, PKCE, sealed cookies
  tests/rls_isolation.rs  cross-tenant RLS tests (real Postgres)
  .sqlx/                  offline query metadata (build without a DB)
apps/web/                 Next.js 15 skeleton (nonce CSP, no source maps, deny rules)
migrations/               0001_initial_schema.sql (11 tables, shipgate_app role, RLS)
infra/docker-compose.yml  Postgres 16, Valkey 7, API, web (localhost-only ports)
infra/postgres/           migration runner + first-boot init scripts
scripts/hooks/pre-commit  gitleaks secret guard
```

## Quick start

```bash
cp .env.example .env
# Fill the empty secrets (see the generation commands in .env.example), e.g.:
for v in POSTGRES_PASSWORD SHIPGATE_APP_DB_PASSWORD REDIS_PASSWORD; do sed -i.bak "s|^$v=$|$v=$(openssl rand -hex 24)|" .env; done
sed -i.bak "s|^JWT_SIGNING_SECRET=$|JWT_SIGNING_SECRET=$(openssl rand -hex 48)|" .env
sed -i.bak "s|^ENCRYPTION_MASTER_KEY=$|ENCRYPTION_MASTER_KEY=$(openssl rand -base64 32)|" .env
sed -i.bak "s|^ADMIN_ROUTE_PREFIX=$|ADMIN_ROUTE_PREFIX=/_ops_$(openssl rand -hex 6)|" .env && rm .env.bak

docker compose -f infra/docker-compose.yml --env-file .env up -d --build
curl -s http://localhost:8080/healthz      # {"status":"ok"}
```

Full Phase 1 verification gate: [docs/PHASE1_VERIFICATION.md](docs/PHASE1_VERIFICATION.md).
