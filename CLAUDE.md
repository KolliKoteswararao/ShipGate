# ShipGate — working rules for agents and contributors

ShipGate audits AI-built apps for 19 security checks and must pass all 19 itself.

## Non-negotiables
- No placeholders, mocks, stubbed handlers, hardcoded bypasses or `TODO`s in security, billing or scanner code.
- Never execute untrusted user code (no `npm install`, `pip install`, `cargo build` or build scripts inside a cloned customer repo).
- Only commercial-safe scanners: gitleaks, opengrep (our own rules in `rules/opengrep` only), osv-scanner, trivy, nuclei, playwright, repomix. Never Semgrep Registry rules or CodeQL.
- Rust API idle RAM < 50 MB. Heavy scans run in ephemeral, resource-capped containers.

## Backend (apps/api, Rust/axum 0.8, sqlx 0.8)
- Tenant data is only touched inside `db::with_tenant_tx` / `db::tenant_tx` (sets `app.current_*` with `set_config(..., true)`).
- Queries use `sqlx::query!` / `query_as!` (compile-time checked). No string-built SQL. After changing a query run
  `cargo sqlx prepare -- --all-targets` against a migrated DB and commit `apps/api/.sqlx`.
- The API connects as `shipgate_app` (no superuser, no BYPASSRLS); it refuses to start otherwise.
- Every user-supplied URL goes through `middleware::ssrf_guard::resolve_public_target` and `pinned_client`.
- Errors: return `AppError`; clients only ever get `{error, request_id}`.
- JSON bodies: `ValidatedJson<T>` with `validator` rules and `#[serde(deny_unknown_fields)]`.
- New endpoints: pick a rate-limit policy from `middleware::rate_limit::policies`.
- Admin endpoints only under `ADMIN_ROUTE_PREFIX` behind `rbac::admin_guard` (404 on any failure).

## Database
- Migrations live in `migrations/`, applied by `infra/postgres/migrate.sh` as the owner role.
- Every tenant table: `ENABLE` + `FORCE ROW LEVEL SECURITY` and policies scoped `TO shipgate_app`.

## Frontend (apps/web, Next.js 15)
- No secrets in `NEXT_PUBLIC_*`; all external/AI/billing calls happen in the API.
- No `dangerouslySetInnerHTML`, no inline `style` attributes (nonce CSP), `productionBrowserSourceMaps: false`.

## Before you commit
- `scripts/install-hooks.sh` once (gitleaks pre-commit).
- `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo audit` in apps/api.
- `npm run typecheck && npm run build && npm audit` in apps/web.
