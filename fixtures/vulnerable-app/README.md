# Deliberately vulnerable fixture ("Acme Notes")

**Never deploy this.** It exists only to prove ShipGate's 19 checks fire.

To keep real-looking secrets out of ShipGate's own repository (and its gitleaks
pre-commit guard), the fixture is *generated*: `build-fixture.sh` assembles the
app plus a git history from the templates in `template/`, inventing random
fake keys at build time.

```bash
fixtures/vulnerable-app/build-fixture.sh /tmp/acme-notes      # repo with history
node /tmp/acme-notes/server.js                                 # live app on :4000
```

Planted flaws (check number → flaw):

| # | Flaw |
|---|------|
| 1 | `sk_live_` key in the client bundle; secret in tracked `.env` |
| 2 | `.env` tracked, `.gitignore` lacks `.env`, server secret read in a `"use client"` component |
| 3 | `/admin` and `/api/admin/users` served with no auth |
| 4 | session cookie without `HttpOnly`/`Secure`, JWT signed without expiry, token in `localStorage` |
| 5 | `/api/notes/:id` returns any user's note (BOLA); Supabase table without RLS |
| 6 | request bodies used without schema validation |
| 7 | `innerHTML = location.hash`, `eval`, no CSP |
| 8 | login endpoint never returns 429 |
| 9 | mass assignment (`...req.body`), GraphQL introspection on |
| 10 | CORS reflects any origin with credentials |
| 11 | no security headers |
| 12 | stack traces on errors, public `app.js.map`, `productionBrowserSourceMaps: true` |
| 13 | `lodash@4.17.15` (known CVEs) and a hallucinated package |
| 14 | unused dependency, starter `/api/hello` and `/api/seed` routes |
| 15 | `/.env`, `/.git/HEAD`, `/.git/config` served over HTTP |
| 16 | string-concatenated SQL, `sslmode=disable`, `postgres` superuser in `DATABASE_URL` |
| 17 | MD5 password hashing, bcrypt cost 8 |
| 18 | GitHub token committed then deleted (still in history) |

Extended rules (reported inside the checks above):

| # | Flaw |
|---|------|
| 1 | `NEXT_PUBLIC_OPENAI_API_KEY` with `dangerouslyAllowBrowser: true` (`app/components/Assistant.tsx`) |
| 2 | `ENV SESSION_SECRET=...` baked into the `Dockerfile` |
| 4 | API auth that calls `next()` when `jwt.verify` throws (`routes/integrations.js`) |
| 9 | Stripe webhook without signature check, link preview that fetches any URL (SSRF), `?next=` open redirect |
| 13 | `.github/workflows/triage.yml`: issue title in a shell command, `write-all` token, action pinned to `@main`; `curl \| bash` in the `Dockerfile` |
