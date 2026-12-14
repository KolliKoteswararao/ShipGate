# Phase 5 verification: billing, unlocks, webhooks and the CI Ship-Gate

Phase 5 adds four things:

- **Payments in two currencies.** Stripe takes US dollars ($39 Audit Pass, $19/mo Solo,
  $79/mo Agency). Razorpay takes Indian rupees by UPI or card (₹2,999, ₹1,499/mo,
  ₹6,499/mo). Both sit behind one `BillingProvider` trait in the Rust API.
- **Safe webhooks.** Each payment webhook is accepted only if its signature matches the raw
  body. Each event is recorded once in `webhook_events`, so a retried event does nothing the
  second time. ShipGate then reads the payment again from Stripe or Razorpay with its own key,
  and only then unlocks anything. A copied or edited webhook cannot unlock features.
- **Unlocks.** A paid plan unlocks four features. An Audit Pass covers one project for
  30 days. Solo and Agency cover every project in the workspace.
  - **Private repository scans.**
  - **AI fixes and 1-click fix PRs.** A workspace that saved its own Claude key in
    Settings can still generate AI fixes without a plan.
  - **The CI Ship-Gate.**
  - **White-label PDF certificates.** These need the Agency plan.
- **CI Ship-Gate.** When a pull request opens or changes, GitHub sends ShipGate a webhook
  (`POST /api/v1/webhooks/github`). ShipGate scans the pull request and the branch it targets,
  and adds a **ShipGate Ship-Gate** check to the pull request. The check fails if the pull
  request adds a new Critical flaw or a hallucinated package. ShipGate also posts one summary
  comment and updates it on every new push.

The check has two parts. A script checks everything it can by itself. Then you make one real
test purchase in your browser, using Stripe's test mode. No real money moves.

## Step 0: get the Phase 5 code

In the Ubuntu window:

```bash
cd ~/shipgate
git fetch origin
git checkout phase-5
git pull
```

## Step 1: run the automatic check

```bash
bash scripts/phase5-verify.sh
```

If anything fails, it stops with a red `STOPPED:` line.

| Part | What it checks |
|---|---|
| A | `npm run typecheck`, `npm run build` and `npm audit` for the website, which now has the `/billing` page. It also checks that there is no `dangerouslySetInnerHTML` and no inline `style` |
| B | The whole Phase 2 check again: it rebuilds and restarts everything and applies migration `0005`. It also confirms that `0005` was recorded |
| C | **The webhook signature tests** for Stripe, Razorpay and GitHub, and the billing tests, run in a Rust container. Part C runs three groups. See the table below |
| D | Sends real signed and forged webhooks to the running API. A correct signature is accepted. The same event sent again is only marked as a duplicate. A forged, stale or missing signature gets `400`. A provider that is not in `.env` yet is skipped |
| E | Creates two test accounts and scans the practice app. See the list below |

Part C's three groups:

| Group | What it checks |
|---|---|
| Signature checks | Accepts a correctly signed event. Rejects these: the wrong secret, an edited body, a replayed old Stripe timestamp, a swapped timestamp, and missing or malformed headers. |
| Fake Stripe and Razorpay servers | What ShipGate sends to start a checkout. How it reads payments: unpaid, wrong amount, wrong plan, cancelled. |
| Real database | Uses the restricted `shipgate_app` database account. It checks five things. An Audit Pass unlocks exactly one project. A cancelled subscription locks again. A payment can never be moved to another workspace. The app cannot give itself a plan. An event is recorded only once. |

What part E checks, in order:

1. The new workspace is on the free plan.
2. The second account cannot see this workspace's billing, and cannot buy for it.
3. Without a plan, *Generate AI fix* and the fix pull request are refused with
   `402 Payment Required`.
4. If Stripe or Razorpay is in `.env`, ShipGate opens a real test-mode checkout page.
5. It grants an Audit Pass the same way a confirmed payment webhook does. Right after that,
   the AI fix is accepted and the fix pull request no longer asks for a plan.

Before step 2, the script prints *"stripe is not configured in .env"* notes. That is expected.

## Step 2: Stripe test mode (one time, about 10 minutes)

### 2a. Keys and prices

1. Create a free account at **https://dashboard.stripe.com/register**. You do not need to
   activate payments. Everything below happens in **test mode**: make sure the *Test mode*
   switch (or the *Sandbox* label) is on at the top of the dashboard.
2. **Developers → API keys**. Copy the **Secret key**. It starts with `sk_test_`.
3. **Product catalog → Add product**, three times:
   - `ShipGate Audit Pass`, price **$39.00**, **One-off**.
   - `ShipGate Solo`, price **$19.00**, **Recurring**, **Monthly**.
   - `ShipGate Agency`, price **$79.00**, **Recurring**, **Monthly**.

   Open each product and copy its **price ID**, which starts with `price_`. Copy the price ID,
   not the product ID (`prod_`).

### 2b. The Stripe CLI, which sends test webhooks to your computer

Stripe's servers cannot reach `localhost`. The Stripe CLI forwards Stripe's test events to
ShipGate for you. To install it in the Ubuntu window, run these commands (from
[Stripe's install page](https://github.com/stripe/stripe-cli#installation)):

```bash
curl -s https://packages.stripe.dev/api/security/keypair/stripe-cli-gpg/public | gpg --dearmor | sudo tee /usr/share/keyrings/stripe.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/stripe.gpg] https://packages.stripe.dev/stripe-cli-debian-local stable main" | sudo tee /etc/apt/sources.list.d/stripe.list
sudo apt update && sudo apt install -y stripe
stripe login          # opens a browser link; press Allow
stripe listen --print-secret
```

The last command prints a secret that starts with `whsec_`. Copy it.

### 2c. Put the values in `.env`

```bash
cd ~/shipgate
set_env() { if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi; }
set_env STRIPE_SECRET_KEY sk_test_paste-yours
set_env STRIPE_WEBHOOK_SECRET whsec_paste-yours
set_env STRIPE_PRICE_PASS_USD price_for-the-39-dollar-pass
set_env STRIPE_PRICE_SOLO_USD price_for-solo
set_env STRIPE_PRICE_AGENCY_USD price_for-agency
```

These stay on your computer. `.env` is git-ignored.

Run the script again:

```bash
bash scripts/phase5-verify.sh
```

Part D now includes the Stripe lines, and part E prints *"stripe checkout page created:
https://checkout.stripe.com/..."*.

## Step 3: the real test purchase (browser)

1. Open a **second** Ubuntu window and leave this running during the test:

   ```bash
   stripe listen --forward-to localhost:8080/api/v1/webhooks/stripe
   ```

2. Go to **http://localhost:3000** and sign in. Open the project for your private test
   repository from Phase 4 (`shipgate-fix-test`). Its GitHub App card should say **Linked**.
3. Press **Run full 19-point scan**. Without a plan it stops with *"Private repositories can be
   scanned with an Audit Pass for this project or a Solo/Agency plan"*.
4. Click **Billing** in the top bar. Make sure **$ USD** is selected. Under *Audit Pass*,
   choose that project and press **Buy Audit Pass**.
5. On Stripe's test checkout page, pay with card `4242 4242 4242 4242`, any future expiry
   date, any CVC and any name.
6. You return to **Billing**. It shows *"Payment confirmed"* and lists **Audit Pass for
   shipgate-fix-test**. In the second Ubuntu window you see the webhook arrive with `[200]`.
7. Go back to the project and press **Run full 19-point scan** again. This time it completes.
   Open a finding: **Generate AI fix** and **Open 1-Click GitHub Fix PR** both work.

**PASS for Phase 5** means three things. Steps 1 and 2 print no `STOPPED:` line. Part C shows
three `test result: ok` lines. Step 3 unlocks the private scan and fix pull requests right
after the payment.

## Optional: Razorpay (INR, UPI) and the CI Ship-Gate

Razorpay and GitHub both send webhooks to a public internet address. Your computer does not
have one, and there is no Razorpay CLI like Stripe's. You can test these two later, on the
Phase 6 server, or now through a tunnel such as `cloudflared tunnel --url http://localhost:8080`.

**Razorpay test mode** (https://dashboard.razorpay.com, *Test Mode* on):

1. **Account & Settings → API Keys**. Generate a key that starts with `rzp_test_`, and copy its
   secret.
2. **Subscriptions → Plans**. Create two monthly plans: ₹1,499 and ₹6,499. Copy their
   `plan_` IDs.
3. **Account & Settings → Webhooks → Add**. The URL is
   `https://<your-tunnel>/api/v1/webhooks/razorpay`. Choose a secret. Tick
   `payment_link.paid` and every `subscription.*` event.
4. Put the values in `.env`:

   ```bash
   set_env RAZORPAY_KEY_ID rzp_test_...
   set_env RAZORPAY_KEY_SECRET ...
   set_env RAZORPAY_WEBHOOK_SECRET ...
   set_env RAZORPAY_PLAN_SOLO_INR plan_...
   set_env RAZORPAY_PLAN_AGENCY_INR plan_...
   ```

5. Run the script again. Then on **Billing** choose **₹ INR**. To pay, use test UPI ID
   `success@razorpay`.

**CI Ship-Gate:**

1. Open your GitHub App's settings.
2. Tick **Webhook → Active**. The URL is `https://<your-tunnel>/api/v1/webhooks/github`. The
   secret is the value of `GITHUB_WEBHOOK_SECRET` in `.env`.
3. Under **Permissions**, add **Checks: Read and write**. Under **Subscribe to events**, tick
   **Pull request**. Accept the new permission on the App's installation page.
4. On the project page, open the **CI Ship-Gate** card and press **Turn on**.
5. Open a pull request on the test repository. A **ShipGate Ship-Gate** check appears and
   ShipGate posts a summary comment. To block merging when the check fails, add it as a
   required check in the branch protection rules.

## If something goes wrong

| Message | What to do |
|---|---|
| *stripe checkout failed (HTTP 400 ...)* | A price ID is wrong or is a product ID (`prod_`). Copy the `price_` ID again |
| *stripe checkout failed (HTTP 503)* | The API could not reach Stripe, or the secret key is wrong. Check `STRIPE_SECRET_KEY`, then see `docker compose -f infra/docker-compose.yml --env-file .env logs --tail 40 api` |
| Billing keeps saying *Waiting for the payment provider* | `stripe listen` is not running, or `STRIPE_WEBHOOK_SECRET` is not the `whsec_` value it printed. Fix it, then copy the `evt_...` id of `checkout.session.completed` from the `stripe listen` window and run `stripe events resend evt_...` |
| `stripe listen` shows `[400]` | The webhook secret in `.env` does not match. Run `stripe listen --print-secret` again, update `.env`, and restart with `docker compose -f infra/docker-compose.yml --env-file .env up -d` |
| *Only workspace owners and admins can buy a plan* | Sign in as the workspace owner |
| *port 9418 is already used* | Run `pkill -f "git daemon"`, then run the script again |
| Anything else | Show the API log with `docker compose -f infra/docker-compose.yml --env-file .env logs --tail 80 api` and paste it into the chat |

## Manual commands (for reviewers)

```bash
# API (needs a migrated database; see docs/PHASE1_VERIFICATION.md)
cd apps/api
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo test        # 98 unit + 7 fake Stripe/Razorpay + 5 billing DB + 3 fake GitHub/Claude + 10 RLS
cargo test --lib -- billing cigate      # signature and PR gate tests only
cargo audit

# Web
cd apps/web && npm ci && npm run typecheck && npm run build && npm audit

# Live webhook signature checks against a running API
API_URL=http://localhost:8080 STRIPE_WEBHOOK_SECRET=... RAZORPAY_WEBHOOK_SECRET=... \
  GITHUB_WEBHOOK_SECRET=... bash scripts/phase5-webhook-check.sh
```
