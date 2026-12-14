#!/bin/sh
# STAGING ONLY. Creates a private test CA (its key is thrown away after
# signing) and a certificate for the staging edge, so the staging stack runs
# over real HTTPS exactly like production. Production uses a public
# certificate instead (docs/DEPLOYMENT.md).
#   Names: staging.shipgate.test (what the scanner targets) and localhost.
#   ca.crt is trusted only by the staging worker (SCAN_DEV_CA_FILE) and by
#   curl --cacert in scripts/phase6-verify.sh.
# Re-run is a no-op until 30 days before expiry.
set -eu
D=/certs
if [ -s "$D/fullchain.pem" ] && [ -s "$D/privkey.pem" ] && [ -s "$D/ca.crt" ] \
   && openssl x509 -checkend 2592000 -noout -in "$D/fullchain.pem" >/dev/null; then
  echo "staging edge certificates are valid"
  exit 0
fi
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
  -subj "/CN=ShipGate staging test CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=staging.shipgate.test" \
  -keyout "$tmp/privkey.pem" -out "$tmp/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:staging.shipgate.test,DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' >"$tmp/ext"
openssl x509 -req -in "$tmp/server.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial \
  -days 397 -extfile "$tmp/ext" -out "$tmp/fullchain.pem" 2>/dev/null
install -m 0644 "$tmp/ca.crt" "$D/ca.crt"
# The chain also carries the test CA: the auth simulation's browser trusts
# exactly this CA's key (Chromium --ignore-certificate-errors-spki-list).
cat "$tmp/ca.crt" >>"$tmp/fullchain.pem"
install -m 0644 "$tmp/fullchain.pem" "$D/fullchain.pem"
# nginx-unprivileged runs as uid/gid 101.
install -m 0600 -o 101 -g 101 "$tmp/privkey.pem" "$D/privkey.pem"
echo "staging edge certificates created (valid 397 days)"
