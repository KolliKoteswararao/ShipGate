#!/bin/sh
# Creates the TLS certificates PostgreSQL serves inside the compose network:
# a private CA (its key is thrown away after signing) and a server cert for
# the host name "postgres". The API and worker verify the server against
# ca.crt (sslmode=verify-full). Re-run is a no-op until 30 days before expiry.
set -eu
D=/certs
if [ -s "$D/server.crt" ] && [ -s "$D/server.key" ] && [ -s "$D/ca.crt" ] \
   && openssl x509 -checkend 2592000 -noout -in "$D/server.crt" >/dev/null; then
  echo "database TLS certificates are valid"
  exit 0
fi
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -subj "/CN=ShipGate internal database CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=postgres" \
  -keyout "$tmp/server.key" -out "$tmp/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:postgres\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' >"$tmp/ext"
openssl x509 -req -in "$tmp/server.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial \
  -days 825 -extfile "$tmp/ext" -out "$tmp/server.crt" 2>/dev/null
install -m 0644 "$tmp/ca.crt" "$D/ca.crt"
install -m 0644 "$tmp/server.crt" "$D/server.crt"
install -m 0600 -o 70 -g 70 "$tmp/server.key" "$D/server.key"
echo "database TLS certificates created (valid 825 days)"
