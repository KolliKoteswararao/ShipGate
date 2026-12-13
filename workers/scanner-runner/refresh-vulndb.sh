#!/bin/sh
# Refreshes the offline vulnerability databases in /db (the shared vuln-DB
# volume). The ShipGate worker runs this in the scanner image with network
# access on a schedule; every customer scan then reads /db read-only with
# --network=none.
set -eu
umask 022
OSV=/db/osv/osv-scalibr
for eco in npm PyPI crates.io Go; do
  mkdir -p "$OSV/$eco"
  curl -fsSL --retry 2 --max-time 600 -o "$OSV/$eco/all.zip.part" \
    "https://osv-vulnerabilities.storage.googleapis.com/$eco/all.zip"
  mv -f "$OSV/$eco/all.zip.part" "$OSV/$eco/all.zip"
done
trivy --cache-dir /db/trivy image --download-db-only --no-progress --quiet
date -u +%Y-%m-%dT%H:%M:%SZ > /db/refreshed_at
echo "vulndb refreshed"
