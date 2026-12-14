# ShipGate

Pre-launch security audits, live auth/database verification and verified Auto-Fix PRs for AI-built web apps.

**Status: Phase 6 verified** (Phase 1: monorepo, PostgreSQL RLS schema, hardened Rust API core. Phase 2, verified: sandboxed scan engine for all 19 checks, live SSE stream, vulnerable fixture gate. Phase 3, verified: interactive frontend, dashboard, badge. Phase 4, verified: AI auto-fix with `git apply --check` validation, GitHub App fix pull requests, signed PDF certificates. Extended rules, verified: OWASP 2025 and LLM Top 10 gaps covered inside the 19 checks, see docs/EXTENDED_RULES.md). Phase 5, verified: Stripe (USD) and Razorpay (INR/UPI) billing with signed, idempotent webhooks, plan unlocks for private scans, AI fixes, fix PRs and white-label PDFs, a `/billing` page, and the GitHub CI Ship-Gate check on pull requests. Phase 6, verified: ShipGate audits itself (100/100 A+, launch not blocked) on its code and a running HTTPS staging copy; production nginx edge, filtered Docker API for scan sandboxes (optional gVisor), database TLS, master-key rotation, zero-downtime rolling deploys (`scripts/deploy.sh`). Checked with `bash scripts/phase6-verify.sh` (see docs/PHASE6_VERIFICATION.md). Runs on Intel/AMD and ARM servers (free start: Oracle Cloud Always Free + Cloudflare, see the deployment guide). Operations: [deployment](docs/DEPLOYMENT.md), [backups and key rotation](docs/RUNBOOK.md), [scan policy](docs/SCAN_POLICY.md).

## Layout

```
apps/api/                 Rust axum API (config, auth, RLS helper, crypto, middleware)
  src/config.rs           fail-fast env validation
  src/db/mod.rs           pool + with_tenant_tx (transaction-local RLS context)
  src/db/queries/         compile-time checked SQLx queries
  src/middleware/         auth/CSRF, rbac + hidden admin guard, rate_limit, security_headers, ssrf_guard
  src/routes/             auth (Argon2id, refresh rotation, GitHub OAuth PKCE), admin, health, scans (+SSE),
                          projects (dashboard, streak, timeline), badge (public SVG shield)
  src/engine/             docker_sandbox, orchestrator (JoinSet), checks/ (19), scanners, live probes,
                          registry (slopsquatting), scoring, events (Redis Streams), queue/worker
  src/crypto.rs           AES-256-GCM envelope encryption, HKDF, HMAC
  src/password.rs         Argon2id (m=65536, t=3, p=4)
  src/tokens.rs           JWT, refresh tokens, PKCE, sealed cookies
  tests/rls_isolation.rs  cross-tenant RLS tests (real Postgres)
  .sqlx/                  offline query metadata (build without a DB)
apps/web/                 Next.js 15 app (nonce CSP, no source maps, deny rules, no inline styles)
  src/app/                landing, scan/[id] Mission Control, dashboard, projects/[id], auth/signin|signup
  src/components/         HeroScanBar, ScoreRing, BentoSecurityMatrix, LiveTerminalStream, FindingDrawer,
                          DiffView (Shiki, class-based), BadgeEmbedCard, CommandPalette (Cmd+K), ScoreTimeline
  src/lib/                api.ts (cookie auth + refresh retry), sse.ts (resumable EventSource), validation (Zod)
migrations/               0001 schema + RLS, 0002 scan engine, 0003 dashboard index + public badge function
rules/                    original opengrep rules (35), nuclei templates, gitleaks scan config
workers/scanner-runner/   pinned gitleaks/opengrep/osv-scanner/trivy/nuclei/repomix image
workers/auth-sim-worker/  Playwright 2-user BOLA/IDOR/RLS simulator
fixtures/vulnerable-app/  deliberately vulnerable app (one flaw per check) for the E2E gate
infra/docker-compose.yml  Postgres 16, Valkey 7, API, scan worker, web (localhost-only ports)
infra/postgres/           migration runner + first-boot init scripts
scripts/hooks/pre-commit  gitleaks secret guard
scripts/e2e-fixture-scan.sh  Phase 2 end-to-end gate
scripts/phase4-verify.sh     Phase 4 gate (certificate, isolation, AI fix job)
scripts/phase5-verify.sh     Phase 5 gate (webhook signatures, billing, plan unlocks)
scripts/phase5-webhook-check.sh  signed/forged webhooks against a running API
scripts/phase6-verify.sh     Phase 6 gate (self-audit, edge, sandbox escapes, zero-downtime deploy)
scripts/deploy.sh            zero-downtime rolling deploy (production | staging)
scripts/cloudflare-real-ip.sh  real visitor IPs when Cloudflare's proxy is in front
infra/nginx/                 production edge (TLS, deny rules, flood limits)
infra/docker-proxy/          filtered Docker API for the scan worker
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

Verification gates: [Phase 1](docs/PHASE1_VERIFICATION.md), [Phase 2](docs/PHASE2_VERIFICATION.md), [Phase 3](docs/PHASE3_VERIFICATION.md), [Phase 4](docs/PHASE4_VERIFICATION.md), [Phase 5](docs/PHASE5_VERIFICATION.md), [Phase 6](docs/PHASE6_VERIFICATION.md).
