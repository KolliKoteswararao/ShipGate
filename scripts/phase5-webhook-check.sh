#!/usr/bin/env bash
# Phase 5: proves the live API checks webhook signatures and records each
# event once. Sends signed and forged webhooks to the running API using the
# same secrets the API was started with. Grants nothing: the signed events
# are types ShipGate ignores, so no payment provider is contacted.
#
#   API_URL=http://localhost:8080 STRIPE_WEBHOOK_SECRET=whsec_... \
#   RAZORPAY_WEBHOOK_SECRET=... GITHUB_WEBHOOK_SECRET=... scripts/phase5-webhook-check.sh
#
# A provider whose secret is not set is skipped.
set -euo pipefail

API_URL="${API_URL:-http://localhost:8080}"
pass=0
fail=0
ok() { echo "  PASS  $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1 (got $2)"; fail=$((fail + 1)); }

hmac() { # secret, data-file -> hex
  openssl dgst -sha256 -hmac "$1" -hex <"$2" | sed 's/^.*= //'
}

post() { # path, body-file, header... -> prints "status body"
  local path=$1 file=$2
  shift 2
  local args=()
  for h in "$@"; do args+=(-H "$h"); done
  curl -sS -o /tmp/sg-wh-body -w '%{http_code}' -X POST "$API_URL$path" \
    -H 'Content-Type: application/json' "${args[@]}" --data-binary "@$file"
}

expect() { # name, wanted-status, got-status
  if [[ "$3" == "$2" ]]; then ok "$1"; else bad "$1" "$3: $(head -c 200 /tmp/sg-wh-body)"; fi
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rand() { head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

if [[ -n "${STRIPE_WEBHOOK_SECRET:-}" ]]; then
  echo "Stripe  ($API_URL/api/v1/webhooks/stripe)"
  printf '{"id":"evt_check%s","type":"invoice.created","data":{"object":{"id":"in_check"}}}' "$(rand)" >"$tmp/s.json"
  t=$(date +%s)
  printf '%s.' "$t" >"$tmp/s.signed"
  cat "$tmp/s.json" >>"$tmp/s.signed"
  sig=$(hmac "$STRIPE_WEBHOOK_SECRET" "$tmp/s.signed")
  expect "correctly signed event is accepted" 200 "$(post /api/v1/webhooks/stripe "$tmp/s.json" "Stripe-Signature: t=$t,v1=$sig")"
  expect "same event again is recognised as a duplicate" 200 "$(post /api/v1/webhooks/stripe "$tmp/s.json" "Stripe-Signature: t=$t,v1=$sig")"
  grep -q '"duplicate":true' /tmp/sg-wh-body && ok "duplicate flag is set" || bad "duplicate flag is set" "$(cat /tmp/sg-wh-body)"
  expect "forged signature is rejected" 400 "$(post /api/v1/webhooks/stripe "$tmp/s.json" "Stripe-Signature: t=$t,v1=$(printf '0%.0s' {1..64})")"
  old=$((t - 3600))
  printf '%s.' "$old" >"$tmp/s.old"
  cat "$tmp/s.json" >>"$tmp/s.old"
  expect "replayed (hour-old) signature is rejected" 400 "$(post /api/v1/webhooks/stripe "$tmp/s.json" "Stripe-Signature: t=$old,v1=$(hmac "$STRIPE_WEBHOOK_SECRET" "$tmp/s.old")")"
  expect "missing signature is rejected" 400 "$(post /api/v1/webhooks/stripe "$tmp/s.json")"
else
  echo "Stripe  skipped (STRIPE_WEBHOOK_SECRET not set)"
fi

if [[ -n "${RAZORPAY_WEBHOOK_SECRET:-}" ]]; then
  echo "Razorpay ($API_URL/api/v1/webhooks/razorpay)"
  printf '{"event":"payment.captured","payload":{}}' >"$tmp/r.json"
  sig=$(hmac "$RAZORPAY_WEBHOOK_SECRET" "$tmp/r.json")
  id="evt_check$(rand)"
  expect "correctly signed event is accepted" 200 "$(post /api/v1/webhooks/razorpay "$tmp/r.json" "X-Razorpay-Signature: $sig" "X-Razorpay-Event-Id: $id")"
  expect "same event id again is a duplicate" 200 "$(post /api/v1/webhooks/razorpay "$tmp/r.json" "X-Razorpay-Signature: $sig" "X-Razorpay-Event-Id: $id")"
  grep -q '"duplicate":true' /tmp/sg-wh-body && ok "duplicate flag is set" || bad "duplicate flag is set" "$(cat /tmp/sg-wh-body)"
  expect "forged signature is rejected" 400 "$(post /api/v1/webhooks/razorpay "$tmp/r.json" "X-Razorpay-Signature: $(hmac wrong-secret "$tmp/r.json")" "X-Razorpay-Event-Id: evt_check$(rand)")"
else
  echo "Razorpay skipped (RAZORPAY_WEBHOOK_SECRET not set)"
fi

if [[ -n "${GITHUB_WEBHOOK_SECRET:-}" ]]; then
  echo "GitHub  ($API_URL/api/v1/webhooks/github)"
  printf '{"zen":"Keep it logically awesome.","hook_id":1}' >"$tmp/g.json"
  sig=$(hmac "$GITHUB_WEBHOOK_SECRET" "$tmp/g.json")
  d="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen)"
  code=$(post /api/v1/webhooks/github "$tmp/g.json" "X-Hub-Signature-256: sha256=$sig" "X-GitHub-Event: ping" "X-GitHub-Delivery: $d")
  [[ "$code" == 200 || "$code" == 202 ]] && ok "correctly signed ping is accepted" || bad "correctly signed ping is accepted" "$code: $(cat /tmp/sg-wh-body)"
  expect "forged signature is rejected" 400 "$(post /api/v1/webhooks/github "$tmp/g.json" "X-Hub-Signature-256: sha256=$(hmac wrong-secret "$tmp/g.json")" "X-GitHub-Event: ping" "X-GitHub-Delivery: $d")"
else
  echo "GitHub  skipped (GITHUB_WEBHOOK_SECRET not set)"
fi

echo
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
