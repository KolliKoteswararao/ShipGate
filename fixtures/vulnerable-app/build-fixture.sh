#!/usr/bin/env bash
# Generates the vulnerable "Acme Notes" repo (with git history) at $1.
set -euo pipefail
DEST="${1:?usage: build-fixture.sh <dest-dir>}"
SRC="$(cd "$(dirname "$0")/template" && pwd)"
rm -rf "$DEST" && mkdir -p "$DEST"
cp -R "$SRC/." "$DEST/"
mv "$DEST/gitignore.txt" "$DEST/.gitignore"
mv "$DEST/env.txt" "$DEST/.env"
mkdir -p "$DEST/.github/workflows" && mv "$DEST/github-triage.yml.txt" "$DEST/.github/workflows/triage.yml"

rand() { (set +o pipefail; LC_ALL=C tr -dc "$1" </dev/urandom 2>/dev/null | head -c "$2"); }
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
STRIPE="sk_""live_$(rand 'A-Za-z0-9' 24)"
DBPW="$(rand 'a-z0-9' 20)"
HDR="$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)"
PAY="$(printf '{"iss":"supabase","ref":"%s","role":"service_role","iat":1700000000,"exp":2000000000}' "$(rand 'a-z' 20)" | b64url)"
SIG="$(rand 'A-Za-z0-9_-' 43)"
GHTOKEN="ghp_$(rand 'A-Za-z0-9' 36)"

grep -rl "__" "$DEST" | while read -r f; do
  sed -i.bak -e "s|__STRIPE_LIVE__|$STRIPE|g" -e "s|__DB_PASSWORD__|$DBPW|g" \
    -e "s|__SUPABASE_SERVICE_JWT__|$HDR.$PAY.$SIG|g" "$f" && rm -f "$f.bak"
done

cd "$DEST"
git init -q -b main
git config user.email fixture@acme.test && git config user.name "Acme Dev"
mkdir -p config
printf '{\n  "github_token": "%s"\n}\n' "$GHTOKEN" > config/deploy.json
git add -A && git commit -q -m "initial commit"
git rm -q config/deploy.json && git commit -q -m "remove deploy config"
git checkout -q -b feature/billing && echo "// billing wip" >> app/components/Billing.tsx && git commit -qam "billing wip" && git checkout -q main
echo "fixture ready at $DEST ($(git rev-list --all --count) commits)"
