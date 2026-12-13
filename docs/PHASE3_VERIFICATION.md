# Phase 3 verification: the interactive frontend

Phase 3 adds the ShipGate website: the landing page with the instant scan bar, the live
19-point Mission Control, the finding drawer, sign-in, the dashboard, the Cmd+K palette and the
public verified badge.

## The quick way (Windows or Linux)

You already have everything installed from Phase 2. In the Ubuntu window:

```bash
cd ~/shipgate
git fetch origin
git checkout phase-3
git pull
bash scripts/phase3-verify.sh
```

The script runs four parts and stops with a red `STOPPED:` line if anything fails.

| Part | What it checks |
|---|---|
| A | `npm run typecheck`, `npm run build` and `npm audit` for `apps/web` |
| B | The whole Phase 2 check again: rebuilds and restarts the stack with the new website, applies migration `0003`, runs the end-to-end fixture scan and prints `PASS` |
| C | The website sends a nonce-based CSP and the other security headers. The scan, dashboard and sign-in pages render. `/.env`, `/.git/config`, `*.map` and `*.sql` return 404. There is no `dangerouslySetInnerHTML` or inline `style`. The badge endpoint hides unknown projects. |
| D | Keeps the practice app running and prints the steps below, so you can watch a live scan in your browser |

## What to try in the browser (part D)

Open **http://localhost:3000**.

1. Click **GitHub Repo**, type `fixtures/acme-notes` and press **Run 60s Pre-Flight Scan**. You
   land on Mission Control: the 19 tiles pulse while scanning and then turn green, amber or red. The
   score ring counts, the status pill reads **LAUNCH BLOCKED**, and the terminal at the bottom
   streams the scanners' output.
2. Click a red tile. A panel slides in with three tabs:
   - **Attacker View** shows the redacted live proof.
   - **Auto-Fix Diff** shows the remediation. Validated diffs arrive with Phase 4.
   - **Fix Prompt** has a copy button for Claude Code or Cursor.
3. Click **Create account** at the top right and sign up. You land on the dashboard.
4. Click **New project**. Give it any name, set the repo to `fixtures/acme-notes` and the URL to the
   `http://…:4000/` address the script printed. Then press **Run full 19-point scan**.
5. When the scan finishes, open **Security Headers** and press **Re-Verify This Check**. That one
   tile re-runs in a few seconds and the score updates.
6. Press **Ctrl+K** anywhere to open the command palette. Use the sun/moon icon for light mode. On
   the dashboard you'll see the security streak, the score timeline and your project. The project
   page has the badge snippet.

Phase 3 passes when parts A–C pass and steps 1–6 work.

## Manual commands (for reviewers)

```bash
# Web app
cd apps/web && npm ci && npm run typecheck && npm run build && npm audit

# API (needs a migrated database; see docs/PHASE1_VERIFICATION.md)
cd apps/api
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo test            # 66 unit tests + 9 RLS isolation tests
cargo audit

# Badge: public, cached for 5 minutes, 404 for unknown or private projects
curl -i http://127.0.0.1:8080/api/v1/badge/<project-slug>.svg
```

## What changed in the API for Phase 3

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/orgs/{org_id}/projects` | Projects with their latest verdict, plus the security streak |
| `POST /api/v1/orgs/{org_id}/projects` | Create a project. Owner or admin only. The URL goes through the SSRF guard. |
| `GET /api/v1/orgs/{org_id}/projects/{id}` | One project, its score timeline (last 30 completed scans) and its streak |
| `GET /api/v1/orgs/{org_id}/scans` | The org's 20 most recent scans |
| `GET /api/v1/badge/{slug}.svg` | Live SVG shield. Anonymous, `Cache-Control: max-age=300`, `CORP: cross-origin` |
| `GET /api/v1/scans/{id}/stream?after=<id>` | Resumes a stream after a re-verify, since EventSource can't set `Last-Event-ID` |

- **Re-verify:** now moves the scan from `completed` to `queued` in one atomic step. Two re-verifies
  can't run at once, and the stream never replays the old verdict as the final one.
- **Findings:** now include `ai_diff`, `ai_prompt` and `fix_pr_url`. They stay empty until Phase 4
  fills them.
- **Rate limits:** `DASHBOARD_READ` is 120 per minute per user. `BADGE` is 300 per minute per IP.
  Creating a project uses `MUTATION`.
- **Migration `0003`:** adds an index for timelines and the `app.public_badge(slug)` SECURITY
  DEFINER function. That function is the only anonymous read, and it returns only what the badge
  shows.

## Dogfooding notes

- **No inline styles anywhere:** Shiki highlighting renders through CSS classes mapped from a
  private sentinel theme. Animations come from CSS keyframes or Framer Motion's CSSOM writes.
  Recharts renders client-only.
- **Command palette scroll lock:** it injects a `<style>` element, which receives the response's
  CSP nonce. A full browser run logs zero CSP violations.
- **Tokens:** they stay in HttpOnly cookies. On a 401, the API client rotates the refresh token
  once and retries. Nothing is written to `localStorage` except the theme and the selected workspace.
- **API origin:** the browser learns where the API is from `SHIPGATE_API_ORIGIN` at runtime. It is
  not a secret and is not a `NEXT_PUBLIC_*` value.
