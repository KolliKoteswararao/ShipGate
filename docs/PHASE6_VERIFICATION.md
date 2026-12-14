# Phase 6 verification: ShipGate audits ShipGate

Phase 6 points ShipGate's own 19-check scanner at ShipGate itself, at both its code and a
running copy of the site, and makes it production-ready:

- **Self-audit: 100/100, grade A+, launch not blocked.** Every finding from the first
  self-scan was fixed. Examples: the database now accepts only encrypted (TLS)
  connections, a vulnerable JWT library was upgraded, and the scanner got better at
  telling real problems from safe code. A small `.shipgateignore` file lists the two
  things that are insecure on purpose: the practice app and the scanner's own rule files.
  It is shown openly on every report ([SCAN_POLICY.md](SCAN_POLICY.md)).
- **A production front door (nginx).** HTTPS only (TLS 1.2 and 1.3), security headers,
  `404` for secret files (`/.env`, `/.git`, source maps, database dumps, backups), and
  `429` for floods.
- **A locked-down scan sandbox.** The scan worker no longer touches Docker directly. It
  goes through a filter that only allows "scan-shaped" containers. Anything that could
  escape to your computer is refused.
- **Zero-downtime updates.** `scripts/deploy.sh` replaces the running app without a single
  failed request. The worker finishes running scans before it is replaced.
- **Key rotation, backups and a deployment guide.** See [DEPLOYMENT.md](DEPLOYMENT.md) and
  [RUNBOOK.md](RUNBOOK.md).

The check is one command. It takes 20 to 40 minutes the first time (it compiles Rust and
builds images), and about 10 minutes after that.

## Step 0: get the Phase 6 code

Open **Docker Desktop** on Windows and wait until it says *Engine running*. Then, in the
Ubuntu window:

```bash
cd ~/shipgate
git fetch origin
git checkout phase-6
git pull
```

## Step 1: run the automatic check

```bash
bash scripts/phase6-verify.sh
```

Each part prints green `ok` lines. If anything fails, it stops with a red `STOPPED:` line
that says what went wrong.

| Part | What it checks |
|---|---|
| A | All Rust unit tests, in a Rust container (scan policy, settings, key rotation, sandbox rules) |
| B | The whole Phase 2 check again: rebuilds everything, starts the stack, scans the practice app. This now goes through the new Docker filter |
| C | Starts **staging**: the same app behind the production nginx, over HTTPS, on https://localhost:8443. It uses a private test certificate |
| D | The front door: TLS 1.3 works, old TLS is refused, plain HTTP redirects to HTTPS, 18 kinds of secret-file URLs return `404`, the security headers are present, the API refuses anonymous access, and a flood gets `429` |
| E | 19 attempts to escape the scan sandbox through the Docker filter: privileged mode, mounting your disk, host network, extra powers, reading other containers, and more. Every one must be refused, and a normal scan container must still be allowed |
| F | **ShipGate scans ShipGate.** It scans this repository and the running staging site with all 19 checks. It creates two throwaway accounts so the cross-user test can sign in as both. It requires a score of at least 98, `launch_blocked = false`, and no Critical or High findings |
| G | The API uses less than 50 MB of memory |
| H | **Zero-downtime deploy.** It keeps loading pages and calling the API (about 1,000 requests) while `scripts/deploy.sh staging` replaces the API and the web app. Every request must succeed |

At the end you should see:

```
    status completed  score 100  grade A+  launch_blocked False
      ...the 19 checks, each "pass"...
      cross-user test: ... 0 of 2 User A resource(s) readable by User B ...
    ok  score >= 98 (A+), launch not blocked, zero Critical/High findings, cross-user test ran
    ...
    1234 requests during the deploy, 0 failed
    ok  API and web app replaced with zero failed requests

PHASE 6 CHECKS PASSED.
```

(The number of requests changes from run to run.)

## Step 2: look at staging in your browser

Open **https://localhost:8443** in your browser on Windows.

1. The browser warns *"Your connection isn't private"*. That is expected: staging uses a
   test certificate that only ShipGate knows. Click **Advanced**, then **Continue to
   localhost**. (A real server gets a normal certificate; see DEPLOYMENT.md.)
2. Sign in with email and password, or create an account. *Sign in with GitHub* does not
   work on staging, because your GitHub OAuth app sends people back to
   `http://localhost:3000`. That is expected.
3. Try **https://localhost:8443/.env** and **https://localhost:8443/.git/config**. Both
   should show only `{"error":"not_found"}`.
4. Run a scan from the dashboard as usual. It works the same as before.

## Step 3: go back to normal development

Staging keeps running after the check. To stop it and start the usual setup again:

```bash
cd ~/shipgate
docker compose -f infra/docker-compose.yml -f infra/docker-compose.staging.yml --env-file .env down
docker compose -f infra/docker-compose.yml --env-file .env up -d
```

Your accounts and scans are kept; `down` does not delete data.

### What changed for local development

- The database now accepts only TLS connections. The certificates are made
  automatically on first start. If you open the database with a tool on Windows, set
  *SSL mode* to `require`.
- The worker reaches Docker through `docker-proxy`. If you ever see `403` errors from
  Docker in the worker's log, a scan tried something the filter blocks. Paste that log
  into the chat.

## If something goes wrong

| You see | What to do |
|---|---|
| `Docker is not running` | Open Docker Desktop, wait for *Engine running*, run the command again |
| `port 9418 is already used` | Run `pkill -f 'git daemon'`, then run the check again |
| `the edge did not start` or `did not answer 200` | Another program may use port 8443. Close it, or run `docker compose -f infra/docker-compose.yml -f infra/docker-compose.staging.yml --env-file .env logs nginx` and paste the output into the chat |
| `a scan sandbox cannot reach` | Paste the whole output into the chat |
| `ShipGate did not pass its own audit` | Paste the list of 19 checks above that line into the chat |
| Part H: `some requests failed during the deploy` | Run the check once more. If it fails again, paste the last 40 lines into the chat |

When it passes, reply **"Phase 6 verified"** (with any notes), and Phase 6 will be merged.
