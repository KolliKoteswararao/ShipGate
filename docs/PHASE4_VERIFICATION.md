# Phase 4 verification: AI auto-fix, GitHub fix PRs, signed PDF certificate

Phase 4 adds three things:

- **AI Auto-Fix.** For a failing finding, ShipGate sends Claude only the affected files, and
  secrets are filtered out first. Claude returns a small diff. ShipGate dry-runs it with
  `git apply --check` and retries once with git's error before showing it.
- **1-click fix pull request.** Through the ShipGate GitHub App, the validated diff becomes a
  `shipgate/fix-*` branch and a pull request on your repository.
- **Signed PDF Pre-Flight Security Certificate.** It is signed with Ed25519, can be checked
  publicly at `/verify/<id>`, and Agency workspaces can white-label it.

The check has two parts. A script checks everything it can by itself. Then you open one real
pull request on GitHub in your browser.

## Step 0: get the Phase 4 code

In the Ubuntu window:

```bash
cd ~/shipgate
git fetch origin
git checkout phase-4
git pull
```

## Step 1: run the automatic check

```bash
bash scripts/phase4-verify.sh
```

If anything fails, it stops with a red `STOPPED:` line.

| Part | What it checks |
|---|---|
| A | `npm run typecheck`, `npm run build` and `npm audit` for the website. Also checks there is no `dangerouslySetInnerHTML` and no inline `style` |
| B | The whole Phase 2 check again: rebuilds and restarts everything, applies migration `0004`, and runs the end-to-end fixture scan (prints `PASS`) |
| C | Creates two test accounts and runs a workspace scan of the practice app. Then it checks five things: the PDF certificate is refused while the scan runs; once the scan finishes, the PDF downloads; a second download reuses the same certificate; the Ed25519 signature verifies; and the other account gets "not found" for the finding, the certificate and the fix. Last, it runs an AI fix job on the CORS finding. |
| D | Says which GitHub App and Claude settings are still missing from `.env` |

Before you do steps 2 and 3, part C ends with *"fix job ran and stopped cleanly: no
ANTHROPIC_API_KEY"*. That is expected.

The script saves a sample certificate as `phase4-sample-certificate.pdf` in the `shipgate`
folder. On Windows, open it from `\\wsl$\Ubuntu\home\<your-ubuntu-name>\shipgate`.

## Step 2: create your ShipGate GitHub App (one time, about 5 minutes)

The App is what lets ShipGate push a fix branch and open a pull request. It only acts on
repositories you install it on.

1. Open **https://github.com/settings/apps/new**.
2. Fill in:
   - **GitHub App name:** something unique, for example `ShipGate Local Kolli`.
   - **Homepage URL:** `http://localhost:3000`
   - **Callback URL:** `http://localhost:8080/api/v1/auth/github/callback`
   - Leave **Request user authorization (OAuth) during installation** unticked.
   - **Webhook:** untick **Active**. Phase 4 does not need webhooks.
3. **Permissions**. Change only these:
   - *Repository permissions*: **Contents: Read and write** and **Pull requests: Read and write**.
     *Metadata: Read-only* is added automatically.
   - *Account permissions*: **Email addresses: Read-only**. Sign-in with GitHub uses this.
4. **Where can this GitHub App be installed?** Choose **Only on this account**. Then press
   **Create GitHub App**.
5. Collect the values from the page that opens:
   - **App ID:** a number near the top.
   - **Client ID:** starts with `Iv`.
   - **Slug:** the last part of the App's public link, `https://github.com/apps/<slug>`.
     For example, `shipgate-local-kolli`.
   - Press **Generate a new client secret** and copy it now, because GitHub shows it only once.
   - Scroll down and press **Generate a private key**. Your browser downloads a `.pem` file.

## Step 3: put the values in `.env`

Get a Claude API key from **https://console.anthropic.com** → *API keys* → *Create key*. It
starts with `sk-ant-`. API usage is billed separately from a Claude Pro plan: add a few dollars
of credits under *Billing* first (one fix costs about 5 cents).

In the Ubuntu window, run these commands one at a time. Replace the example values with yours,
and replace the Windows user name and `.pem` file name with your own:

```bash
cd ~/shipgate
cp "/mnt/c/Users/<your-windows-name>/Downloads/<your-app-name>.private-key.pem" ~/shipgate-app.pem
chmod 600 ~/shipgate-app.pem

set_env() { if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi; }
set_env GITHUB_APP_ID 1234567
set_env GITHUB_APP_SLUG shipgate-local-kolli
set_env GITHUB_CLIENT_ID Iv23liEXAMPLE
set_env GITHUB_CLIENT_SECRET paste-the-client-secret-here
set_env GITHUB_APP_PRIVATE_KEY_BASE64 "$(base64 -w0 ~/shipgate-app.pem)"
set_env GITHUB_WEBHOOK_SECRET "$(openssl rand -hex 32)"
set_env ANTHROPIC_API_KEY sk-ant-paste-your-key-here
```

These values stay on your computer. `.env` is git-ignored and never committed.

Instead of putting the Claude key in `.env`, you can paste it later in the website under
**Settings → Claude API key**. That key is stored encrypted for your workspace only.

Now run the script again:

```bash
bash scripts/phase4-verify.sh
```

This time part C asks Claude for a real fix to the practice app's CORS bug. It should print
*"Claude wrote a fix for the CORS finding and it passed git apply --check"*, followed by the
diff. Part D should say the GitHub App, sign-in and Claude key are set.

## Step 4: the real pull request (browser)

### 4a. Make a private test repository on GitHub

1. Open **https://github.com/new**. Name it `shipgate-fix-test` and choose **Private**. Do not
   add a README. Press **Create repository**.
2. Put the practice app in it. In the Ubuntu window:

   ```bash
   bash ~/shipgate/fixtures/vulnerable-app/build-fixture.sh ~/shipgate-fix-test
   cd ~/shipgate-fix-test
   git remote add origin https://github.com/<your-github-name>/shipgate-fix-test.git
   git push -u origin main
   ```

   When git asks for a password, paste a GitHub token rather than your password:
   - Create it at **https://github.com/settings/personal-access-tokens/new**.
   - Under *Repository access*, choose *Only select repositories* and pick `shipgate-fix-test`.
   - Set *Contents* to *Read and write*.

   The practice app contains fake, randomly generated keys on purpose. Keep the repository
   **private**.

### 4b. Do the fix in ShipGate

Open **http://localhost:3000** and sign in. Your Phase 3 account works.

1. **Settings → Connect GitHub.** Approve on GitHub. You come back to Settings with
   *"Your GitHub account is connected"*.
2. **Dashboard → New project.**
   - Name: anything.
   - Repository: `<your-github-name>/shipgate-fix-test`.
   - Leave the URL empty.
3. On the project page, open the **GitHub App** card:
   1. Press **Install GitHub App**. On GitHub, choose *Only select repositories* →
      `shipgate-fix-test` → **Install**.
   2. Come back and press **Link repository**. The card shows **Linked**.
4. Press **Run full 19-point scan**. The repository is private, so ShipGate clones it with the
   App's short-lived token.
5. When the scan finishes:
   1. Click the red **CORS Settings** tile, then the **Auto-Fix Diff** tab.
   2. Press **Generate AI fix**. In under a minute you see an explanation, a green **Passes git
      apply --check** label, the diff and a *How to check it worked* command.
6. Press **Open 1-Click GitHub Fix PR**. When it finishes, the button changes to **View fix pull
   request**. Click it.
7. On GitHub, check the pull request:
   - it comes from a branch named `shipgate/fix-cors_settings-xxxxxxxx`;
   - the *Files changed* tab shows only the change ShipGate showed you;
   - GitHub says **This branch has no conflicts with the base branch**, so you can merge it.
8. Back on the scan page, press **Download PDF Certificate** and open the PDF. Then open the
   verify link printed at the bottom of the certificate. It should say **Genuine ShipGate
   certificate**.

Optional: to try white-labelling, open **Settings → White-label certificates**. It applies to
Agency workspaces only. Billing arrives in Phase 5, so for a local test switch your workspace to
Agency:

```bash
cd ~/shipgate
docker compose -f infra/docker-compose.yml --env-file .env exec -T postgres \
  psql -U postgres -d shipgate -c "UPDATE organizations SET plan_tier='agency' WHERE name='<your workspace name>'"
```

**Phase 4 passes when** the script's parts A–C pass, step 6 produces a clean pull request that
GitHub can merge, and the certificate's verify page says *Genuine*.

## If something goes wrong

| What you see | What to do |
|---|---|
| Link says *Connect your GitHub account first* | Press **Connect GitHub** in that card, approve, then **Link repository** again |
| Link says the App *is not installed on this repository* | Press **Install GitHub App** and include `shipgate-fix-test` |
| Link says you can't push | Use a repository your GitHub account owns or can write to |
| *No Claude API key is set* | Do step 3, or paste a key in Settings |
| *Claude rejected the request* (`ai_request_rejected`) | Run `docker compose -f infra/docker-compose.yml --env-file .env logs worker \| grep "AI request rejected"` to see Claude's reason. Most often the API account has no credits: the Claude Pro plan does not include API usage, so add credits at console.anthropic.com → Billing (a fix costs about 5 cents) |
| *Claude rejected the API key* | Check the key in console.anthropic.com and save it again |
| *The affected file contains a secret* | Expected for some findings. ShipGate never sends files with secrets to the AI, so use the Fix Prompt tab |
| *Manual diff: did not apply cleanly* | Press **Regenerate**. If it happens again, copy the Fix Prompt into Claude Code |
| *The fix no longer applies* | The code changed since the scan. Re-scan, then generate the fix again |
| Anything else | Show the worker log with `docker compose -f infra/docker-compose.yml --env-file .env logs --tail 80 worker` and paste it into the chat |

## Manual commands (for reviewers)

```bash
# API (needs a migrated database; see docs/PHASE1_VERIFICATION.md)
cd apps/api
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo test                     # 85 unit + 3 fake GitHub/Claude + 10 RLS isolation tests
cargo test --test autofix_sandbox -- --ignored   # repomix + gitleaks gate + git apply in real sandboxes (needs Docker)
cargo audit

# Web
cd apps/web && npm ci && npm run typecheck && npm run build && npm audit
```

## What changed in the API for Phase 4

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/findings/{id}` | One finding's fix and PR state. Workspace members only |
| `POST /api/v1/findings/{id}/generate-fix` | Queues an AI fix (202). Rate limit: 20 per hour |
| `POST /api/v1/findings/{id}/open-pr` | Opens the fix PR from a validated diff (202). Needs a linked repository |
| `POST /api/v1/orgs/{org}/projects/{id}/github`, `DELETE` same | Link or unlink the GitHub App. Owner or admin only. Linking first checks that your own GitHub account can push |
| `GET /api/v1/orgs/{org}/settings` | AI key status, branding and GitHub App status |
| `PUT /api/v1/orgs/{org}/ai-key`, `DELETE` same | Bring your own Claude key. It is encrypted with the workspace-bound envelope key |
| `PUT /api/v1/orgs/{org}/branding` | Agency name, and a logo given as an https link to a PNG. The logo is fetched through the SSRF guard, up to 512 KB |
| `GET /api/v1/scans/{id}/certificate.pdf` | Signed PDF. Workspace scans only, after completion. Certificates are stored and immutable |
| `GET /api/v1/certificates/{id}` | Public verification: the signed payload, the signature, the public key and `valid` |
| `GET /api/v1/auth/github?mode=link` | Connect GitHub to an account that is already signed in |

Safety rules this phase follows:

- **Nothing from your repository is executed.**
- **Only the affected files reach the AI.** These are files matching the finding's own globs, up
  to about 8,000 tokens. Before anything is sent, gitleaks (with ShipGate's rules) and repomix's
  own secret check both run, and any flagged file is left out.
- **Diffs are checked before they are applied.** ShipGate rejects any diff that renames files,
  changes file modes, touches `.github/workflows` or `.git`, adds binary content, changes more
  than 8 files, or is larger than 64 KB.
- **The PR is built through GitHub's API on a `shipgate/fix-*` branch.** It uses a token limited
  to the one repository, with access to contents and pull requests only.
