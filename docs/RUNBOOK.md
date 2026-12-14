# ShipGate runbook: backups, restores and key rotation

All commands run on the server in `/opt/shipgate`, with

```bash
P="docker compose -f infra/docker-compose.yml -f infra/docker-compose.prod.yml --env-file .env"
```

## What must never be lost

| Item | Where | How it is protected |
|---|---|---|
| Database (accounts, projects, scans, certificates, billing) | `pgdata` volume | nightly encrypted dump, kept off the server |
| `.env` (all secrets, above all `ENCRYPTION_MASTER_KEY`) | server | copy in a password manager; update it after every rotation |
| GitHub App private key | `.env` (`GITHUB_APP_PRIVATE_KEY_BASE64`) | GitHub can issue a new one at any time |

Everything else is rebuilt automatically: Valkey holds only queues and rate-limit counters
(scans still queued at a disaster are simply lost and can be re-run), database TLS
certificates are recreated by `pg-certs`, and the website certificate by certbot.

A database backup is useless without `ENCRYPTION_MASTER_KEY`: GitHub tokens and saved
Claude keys in it are encrypted with that key, and certificates are signed with a key
derived from it.

## Backups

### Nightly encrypted dump

Use [age](https://age-encryption.org) with a key pair whose **private** half is not on
the server (it lives in your password manager), so a stolen server cannot read old
backups.

```bash
sudo apt-get install -y age
age-keygen -o shipgate-backup.key        # on your own computer; keep this file safe
# copy the "public key: age1..." line to the server:
echo 'age1...' | sudo tee /opt/shipgate/backup.pub
```

`/opt/shipgate/backup.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail
cd /opt/shipgate
P="docker compose -f infra/docker-compose.yml -f infra/docker-compose.prod.yml --env-file .env"
out="/var/backups/shipgate/shipgate-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
mkdir -p /var/backups/shipgate
$P exec -T postgres pg_dump -U postgres -d shipgate -Fc \
  | age -R /opt/shipgate/backup.pub > "$out"
find /var/backups/shipgate -name '*.dump.age' -mtime +14 -delete
# off-site copy: any object storage with versioning or object lock, e.g.
# rclone copy "$out" offsite:shipgate-backups/
```

```bash
sudo chmod 700 /opt/shipgate/backup.sh
echo '17 2 * * * root /opt/shipgate/backup.sh' | sudo tee /etc/cron.d/shipgate-backup
```

`pg_dump` takes a consistent snapshot while ShipGate keeps running. The dump includes
the row-level security policies; database roles live outside the dump and are created
by the database's first start.

### Restore drill (do this monthly)

On your own computer, with the private key:

```bash
age -d -i shipgate-backup.key shipgate-YYYYMMDD.dump.age > shipgate.dump
docker run -d --name sg-restore -e POSTGRES_PASSWORD=drill postgres:16-alpine
sleep 5
docker exec sg-restore psql -U postgres -c 'CREATE ROLE shipgate_app NOLOGIN' -c 'CREATE DATABASE shipgate'
docker exec -i sg-restore pg_restore -U postgres -d shipgate --no-owner < shipgate.dump
docker exec sg-restore psql -U postgres -d shipgate -c 'SELECT count(*) FROM users' -c 'SELECT count(*) FROM scans'
docker rm -f sg-restore && rm shipgate.dump
```

The counts should match what the app shows.

### Restoring production

```bash
$P stop api web worker                     # nginx answers 503 meanwhile
age -d -i shipgate-backup.key shipgate-YYYYMMDD.dump.age > /tmp/shipgate.dump   # on a trusted machine, then copy over
$P exec -T postgres pg_restore -U postgres -d shipgate --clean --if-exists --single-transaction < /tmp/shipgate.dump
$P exec -T postgres /usr/local/bin/shipgate-migrate      # migrations newer than the dump
$P start api web worker
shred -u /tmp/shipgate.dump
```

On a brand-new server, first follow [DEPLOYMENT.md](DEPLOYMENT.md) with the **same
`.env`**, then run the restore above.

## Rotating secrets

Change the value in `.env`, then apply it. `bash scripts/deploy.sh production` applies
API/web/worker settings with no downtime. Afterwards, update the copy in your password
manager.

### `ENCRYPTION_MASTER_KEY` (stored tokens, saved Claude keys, certificate signatures)

Rotation keeps everything readable:

1. Generate the new key: `openssl rand -base64 32`.
2. In `.env`, move the current value to `ENCRYPTION_MASTER_KEY_PREVIOUS` (comma-separated,
   newest first, at most 3) and put the new value in `ENCRYPTION_MASTER_KEY`.
3. `bash scripts/deploy.sh production`.

What happens next:

- New data is encrypted, and new certificates are signed, with the new key only.
- Existing records stay readable through the previous key. Each one moves to the new key
  when it is written again: a GitHub token on the user's next GitHub sign-in, a saved
  Claude key when it is saved again.
- Certificates issued before the rotation keep verifying on the public verify page while
  their key is listed in `ENCRYPTION_MASTER_KEY_PREVIOUS`.

Keep the previous key listed as long as old certificates must verify. **If the old key
leaked**, remove it from `ENCRYPTION_MASTER_KEY_PREVIOUS` straight away and deploy: records
still under it can no longer be decrypted (users reconnect GitHub and re-save their Claude
key), and certificates signed with it show as not verifiable. Re-issue certificates for
projects that need them by running a new scan.

### `JWT_SIGNING_SECRET`

`openssl rand -hex 48`, then deploy. Every session is invalidated: all users sign in
again. During the one-minute roll a user may be asked to sign in twice.

### Database passwords

Postgres keeps one password per role, so expect a few seconds of errors for new database
connections between the two steps; do it in a quiet moment.

```bash
NEW=$(openssl rand -hex 32)
$P exec -T postgres psql -U postgres -v pw="$NEW" -c "ALTER ROLE shipgate_app PASSWORD :'pw'"
# set SHIPGATE_APP_DB_PASSWORD=$NEW in .env, then:
bash scripts/deploy.sh production
```

For the superuser, the same with `ALTER ROLE postgres` and `POSTGRES_PASSWORD` (nothing
but migrations and backups use it, so no deploy is needed).

### `REDIS_PASSWORD`

Valkey reads its password at start, so it is restarted (about 5 seconds; queued scans are
kept on disk and continue):

```bash
# set the new REDIS_PASSWORD in .env, then:
$P up -d valkey api web worker
```

### Database TLS certificates

`pg-certs` renews the server certificate 30 days before it expires (825-day lifetime) on
any `up`. Restart Postgres afterwards so it loads it: `$P restart postgres` (API
connections reconnect on their own). To replace the whole certificate authority (for
example after a server compromise):

```bash
$P stop api worker postgres
docker volume rm shipgate_pgcerts        # name as shown by: docker volume ls
$P up -d
```

### Website certificate

Automatic: certbot renews it and its deploy hook reloads nginx
([DEPLOYMENT.md](DEPLOYMENT.md), section 3). Check with `sudo certbot renew --dry-run`.

### Third-party secrets

| Secret | Where to rotate | Notes |
|---|---|---|
| `STRIPE_SECRET_KEY` | Stripe Dashboard, API keys, "Roll key" (you can keep the old one valid for a while) | deploy, then expire the old key |
| `STRIPE_WEBHOOK_SECRET` | Stripe Dashboard, Webhooks, endpoint, "Roll secret" | deploy at once; Stripe retries failed events for 3 days |
| `RAZORPAY_KEY_SECRET` | Razorpay Dashboard, API Keys, "Regenerate" | the old secret stops at once, so deploy straight after |
| `RAZORPAY_WEBHOOK_SECRET` | Razorpay Dashboard, Webhooks, edit | deploy at once |
| `GITHUB_CLIENT_SECRET` | GitHub OAuth App settings (two secrets can be active) | add new, deploy, delete old |
| `GITHUB_APP_PRIVATE_KEY_BASE64` | GitHub App settings, "Generate a private key" (several can be active) | `base64 -w0 key.pem`, deploy, delete the old key on GitHub |
| `GITHUB_WEBHOOK_SECRET` | GitHub App settings, Webhook secret | deploy at once; redeliver missed events from the App's "Advanced" tab |
| `ANTHROPIC_API_KEY` | Claude Console, API keys | create new, deploy, delete old |
| `ADMIN_ROUTE_PREFIX` | `.env` only | `openssl rand -hex 16`; deploy; the old admin URL answers 404 |

## If you think the server was compromised

1. Take it off the internet (cloud firewall), keep the disk for investigation.
2. Build a new server from [DEPLOYMENT.md](DEPLOYMENT.md).
3. Rotate **every** secret above, with `ENCRYPTION_MASTER_KEY` handled as "leaked".
4. Restore the latest backup taken before the compromise.
5. Tell affected users, and ask them to revoke and reconnect GitHub access.
