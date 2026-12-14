# Deploying ShipGate to production

This guide sets up ShipGate on one Linux server with Docker, and then updates it with
**zero downtime**. Everything runs from this repository with Docker Compose:

```
internet ──443/80──> nginx (TLS, deny rules, flood limits)
                       ├── web  x2   Next.js
                       └── api  x2   Rust API
                     worker x1 ──> docker-proxy (filtered Docker API) ──> scan sandboxes
                     postgres (TLS only, row-level security)   valkey (queues, rate limits)
```

Only nginx is reachable from the internet. Postgres, Valkey, the API and the web app have
no published ports (`infra/docker-compose.prod.yml`).

## 1. Server

- Ubuntu 24.04 LTS (or any Linux with Docker Engine 27+ and the Compose plugin), 4 vCPU,
  8 GB RAM, 60 GB disk. Scans run in sandboxes capped at `SCAN_MEMORY_LIMIT_MB` each, so
  memory grows with `SCAN_CONCURRENCY`.
- Install Docker Engine from Docker's own apt repository (docs.docker.com/engine/install).
- Firewall: allow only SSH, HTTP and HTTPS.

  ```bash
  sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw allow 443/tcp && sudo ufw enable
  ```

  Docker's published ports bypass ufw, which is why nothing except nginx publishes a port.
- A DNS `A` record (and `AAAA` if you have IPv6) for your domain pointing at the server.
- Intel/AMD (x86-64) and ARM (aarch64) servers both work: every image builds for the
  server's own CPU. For a ₹0 start on an Oracle Cloud ARM server with Cloudflare in front,
  follow [section 8](#8-free-start-oracle-cloud-always-free--cloudflare) first.

### Optional but recommended: gVisor for scan sandboxes

Scans already run with no capabilities, a read-only root, no network unless the check
needs it, and memory/process limits. gVisor adds a second kernel boundary in front of
the host kernel.

```bash
# gVisor's official apt repository (gvisor.dev/docs/user_guide/install)
curl -fsSL https://gvisor.dev/archive.key | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
  | sudo tee /etc/apt/sources.list.d/gvisor.list
sudo apt-get update && sudo apt-get install -y runsc
sudo runsc install && sudo systemctl restart docker
docker run --rm --runtime=runsc hello-world        # must print "Hello from Docker!"
```

Then set `SANDBOX_RUNTIME=runsc` in `.env`. The Docker filter accepts only `runc` or
`runsc`. Run one guest scan after switching, and check that the live log shows every
check finishing. ShipGate was verified with the default runtime (`runc`); gVisor is
not available inside Docker Desktop.

## 2. Configuration (`.env`)

```bash
git clone https://github.com/KolliKoteswararao/ShipGate.git /opt/shipgate
cd /opt/shipgate && cp .env.example .env && chmod 600 .env
```

Fill in every secret with fresh random values (`openssl rand -hex 32`, and
`openssl rand -base64 32` for `ENCRYPTION_MASTER_KEY`). The production values that differ
from development:

| Variable | Production value |
|---|---|
| `APP_ENV` | `production` (the API then refuses test keys, http URLs and dev-only settings) |
| `API_PUBLIC_URL`, `FRONTEND_URL` | `https://your.domain` |
| `ALLOWED_ORIGINS` | `https://your.domain` |
| `SHIPGATE_API_ORIGIN` | `https://your.domain` |
| `TRUST_PROXY_HEADERS` | `true` (set by the prod overlay; nginx overwrites `X-Forwarded-For`) |
| `TLS_CERT_DIR` | `/opt/shipgate/tls` (holds `fullchain.pem` and `privkey.pem`) |
| `ACME_WEBROOT` | `/opt/shipgate/acme` |
| `DOCKER_GID` | output of `getent group docker \| cut -d: -f3` |
| `SANDBOX_RUNTIME` | `runsc` if you installed gVisor, otherwise leave empty |
| `SCAN_GIT_BASE_URL`, `SSRF_DEV_ALLOW_CIDRS`, `SCAN_DEV_CA_FILE` | **empty** (staging/dev only; the API refuses them in production) |
| Stripe / Razorpay | live keys and live webhook secrets |
| GitHub OAuth app / GitHub App | callback and webhook URLs on `https://your.domain` |

Keep a copy of `.env` in your password manager. Without `ENCRYPTION_MASTER_KEY`, stored
GitHub tokens and saved Claude keys cannot be decrypted (see [RUNBOOK.md](RUNBOOK.md)).

## 3. Certificates (Let's Encrypt, webroot)

nginx needs a certificate to start, so start with a short-lived self-signed one, then
replace it with a real one:

```bash
sudo mkdir -p /opt/shipgate/tls /opt/shipgate/acme
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=your.domain" \
  -keyout /opt/shipgate/tls/privkey.pem -out /opt/shipgate/tls/fullchain.pem
sudo chown 101 /opt/shipgate/tls/privkey.pem && sudo chmod 600 /opt/shipgate/tls/privkey.pem
```

(nginx runs as uid 101 inside its container, so the key belongs to uid 101.)

Build the sandbox images and start the stack (section 4), then request the real
certificate. nginx serves `/.well-known/acme-challenge/` from `ACME_WEBROOT` on port 80:

```bash
sudo apt-get install -y certbot
cat > /opt/shipgate/renew-hook.sh <<'EOF'
#!/bin/sh
set -e
install -m 644 "$RENEWED_LINEAGE/fullchain.pem" /opt/shipgate/tls/fullchain.pem
install -m 600 -o 101 "$RENEWED_LINEAGE/privkey.pem" /opt/shipgate/tls/privkey.pem
cd /opt/shipgate && docker compose -f infra/docker-compose.yml -f infra/docker-compose.prod.yml \
  --env-file .env exec -T nginx nginx -s reload
EOF
sudo chmod 755 /opt/shipgate/renew-hook.sh
sudo certbot certonly --webroot -w /opt/shipgate/acme -d your.domain \
  --deploy-hook /opt/shipgate/renew-hook.sh
```

certbot's own timer renews it automatically and runs the hook each time. Check with
`sudo certbot renew --dry-run`.

## 4. First start

```bash
cd /opt/shipgate
# sandbox images used by the worker
docker build -f workers/scanner-runner/Dockerfile -t shipgate-scanner-runner:latest .
docker build -f workers/auth-sim-worker/Dockerfile -t shipgate-auth-sim:latest .
P="docker compose -f infra/docker-compose.yml -f infra/docker-compose.prod.yml --env-file .env"
$P build
$P up -d
$P ps                                          # everything "healthy" / "running"
curl -sS -o /dev/null -w '%{http_code}\n' https://your.domain/   # 200 once the certificate is real
```

Postgres creates its own TLS certificates on first start (`pg-certs`), applies the
schema, and the API refuses to start unless it connects as the restricted `shipgate_app`
role over verified TLS.

## 5. Zero-downtime updates

```bash
cd /opt/shipgate
git pull
bash scripts/deploy.sh production
```

What the script does, in order:

1. **Builds** the new images while the old containers keep serving.
2. **Migrates** the database (`infra/postgres/migrate.sh`). Old and new code run side by
   side for about a minute, so every migration must work with both (see below).
3. **Reloads nginx** to pick up any configuration change (before the roll, never during it).
4. **Rolls the API, then the web app.** For each, it starts as many new containers as are
   running, waits until they report healthy, waits 20 s so nginx's DNS refresh (every
   10 s) sees them, then stops the old ones. A stopping container closes its port at once,
   finishes requests already running, and stays up 15 s more (`SHUTDOWN_LINGER_SECS`).
   nginx gets an instant refusal, retries the request on a new container and marks the
   old one down (`fail_timeout=30s`), so no request is sent to an address that has gone.
   If the new containers never become healthy, the script removes them and stops; the
   old version keeps serving.
5. **Replaces the worker.** The old worker starts no new scans, finishes running ones
   (up to 9 minutes; compose gives it 10), and exits. Queued scans wait in Valkey and run
   on the new worker. A scan cut off by a crash is re-queued and re-run.

Measured on the staging stack: three deploys back to back under constant traffic
(3,851 requests to pages and the API) gave 0 failed requests and no slow retries.

### Migrations: expand, then contract

Because old and new code overlap during a deploy, change the schema in two releases:

- **Release 1 (expand):** add new tables/columns (nullable or with a default), new
  indexes, new RLS policies. Code
  writes both the old and the new shape.
- **Release 2 (contract):** once no running code uses the old shape, drop it.

Never rename or drop a column, or add a `NOT NULL` without a default, in the same release
as the code that stops using it. Every new tenant table needs `ENABLE` and
`FORCE ROW LEVEL SECURITY` with policies `TO shipgate_app`.

### Rolling back

```bash
git checkout <previous tag or commit>
bash scripts/deploy.sh production
```

Migrations are not reversed automatically; with expand/contract the previous release
still works against the expanded schema.

## 6. How the worker reaches Docker

The worker never sees `/var/run/docker.sock`. It talks to `docker-proxy` (HAProxy,
`infra/docker-proxy/haproxy.cfg`) on an internal network with no other members. The
proxy allows only what a scan needs: create a container named `sg-...` from an allowed
sandbox image with the sandbox label, read-only root, all capabilities dropped,
`no-new-privileges`, memory and process limits and network `none` or `bridge`; then
start, attach, wait and delete it, plus the scanner's named volumes. Everything else
(privileged mode, host mounts, added capabilities, host namespaces, devices, published
ports, other images or names, exec, image pulls) gets `403`. `scripts/phase6-verify.sh`
tries 19 such escapes and requires every one to be refused.

The allowed images follow `SCANNER_IMAGE` and `AUTH_SIM_IMAGE` (`SANDBOX_IMAGES` for
`docker-proxy` in `infra/docker-compose.yml`), so changing those in `.env` is enough.

## 7. Day-to-day

- Status: `$P ps`; logs: `$P logs -f --tail 100 api worker nginx`.
- nginx's access log shows the path (never the query string), status, time, and which
  replica answered (`upstream=`).
- Backups, restores and secret rotation: [RUNBOOK.md](RUNBOOK.md).

## 8. Free start: Oracle Cloud Always Free + Cloudflare

This runs ShipGate at no monthly cost: Oracle's free ARM server runs everything, and
Cloudflare's free plan sits in front for DNS, HTTPS, caching of static files and DDoS
protection. Cloudflare cannot run ShipGate itself (scans need Docker on a real server).

Know the two limits before you start:

- **Size.** Oracle's free ARM allowance is 2 OCPUs and 12 GB of memory in total, and
  200 GB of disk. That is enough for ShipGate with `SCAN_CONCURRENCY=1` or `2`.
- **Idle reclaim.** Oracle may reclaim an Always Free instance that is idle for 7 days
  (95th-percentile CPU under 20%, network under 20% and, on ARM, memory under 20%). A
  new site with few visitors can look idle. Keep off-server backups
  ([RUNBOOK.md](RUNBOOK.md)) so a reclaimed server costs you an hour, not your data, and
  move to a paid server (for example Hetzner CX33, about €9 a month) once you have
  paying customers.

### 8.1 Create the server (Oracle Cloud)

1. Sign up at cloud.oracle.com. Oracle asks for a card to verify you; Always Free
   resources are not charged. Your **home region** cannot be changed later, so pick the
   one nearest your users (for India: Mumbai or Hyderabad).
2. Compute → Instances → Create instance:
   - Image: **Canonical Ubuntu 24.04** (the aarch64 build is chosen automatically for
     the shape below).
   - Shape: Ampere → **VM.Standard.A1.Flex**, 2 OCPUs, 12 GB memory.
   - Networking: keep "Assign a public IPv4 address" on.
   - SSH keys: upload your public key (or download the generated private key and keep it).
   - Boot volume: set 100 GB (the default 47 GB is tight for Docker images).
   - If Oracle says "Out of capacity", try another availability domain or try again later.
3. Open ports 80 and 443 in Oracle's network: Networking → Virtual cloud networks → your
   VCN → Security Lists → Default → Add ingress rules: source `0.0.0.0/0`, TCP, destination
   port `80`, and a second rule for `443`. (After 8.3 you can narrow these to Cloudflare's
   ranges, see 8.4.)
4. Oracle's Ubuntu images also have their own firewall rules. SSH in
   (`ssh ubuntu@<public IP>`) and open the same two ports there:

   ```bash
   sudo iptables -I INPUT 5 -p tcp --dport 80 -m state --state NEW -j ACCEPT
   sudo iptables -I INPUT 5 -p tcp --dport 443 -m state --state NEW -j ACCEPT
   sudo netfilter-persistent save
   ```

   Do not enable `ufw` on these images; it conflicts with Oracle's rules.
5. Install Docker Engine (docs.docker.com/engine/install/ubuntu, the arm64 packages are
   picked automatically) and add yourself to the `docker` group. Then continue with
   [section 2](#2-configuration-env), using these values in `.env`:

   | Variable | Value on the free server |
   |---|---|
   | `SCAN_CONCURRENCY` | `1` (or `2`) |
   | `SCAN_MEMORY_LIMIT_MB` | `512` (default) |

The first build compiles the Rust API on 2 ARM cores and takes roughly 20–40 minutes;
later builds reuse the cache. The scanner image downloads the ARM builds of gitleaks,
osv-scanner, trivy, nuclei and opengrep, each checked against a pinned sha256.

### 8.2 Put the domain on Cloudflare

1. Create a free account at cloudflare.com → Add a site → your domain → Free plan.
2. At the company where you bought the domain, replace its nameservers with the two
   Cloudflare shows you. This can take from minutes to a day.
3. Cloudflare → DNS → Records → Add record: type `A`, name `@` (or a subdomain), IPv4 =
   the Oracle server's public IP, **Proxy status: Proxied** (orange cloud).

### 8.3 HTTPS with a Cloudflare origin certificate (replaces section 3)

Behind Cloudflare's proxy you do not need Let's Encrypt. Cloudflare issues a free
certificate for the connection between Cloudflare and your server:

1. Cloudflare → SSL/TLS → Overview: set the mode to **Full (strict)**.
2. SSL/TLS → Origin Server → Create Certificate: RSA (2048), your domain and
   `*.your.domain`, validity 15 years → Create.
3. On the server, save the two blocks Cloudflare shows:

   ```bash
   sudo mkdir -p /opt/shipgate/tls /opt/shipgate/acme
   sudo nano /opt/shipgate/tls/fullchain.pem   # paste "Origin Certificate"
   sudo nano /opt/shipgate/tls/privkey.pem     # paste "Private Key" (shown only once)
   sudo chown 101 /opt/shipgate/tls/privkey.pem && sudo chmod 600 /opt/shipgate/tls/privkey.pem
   ```

4. SSL/TLS → Edge Certificates: turn on **Always Use HTTPS**, Minimum TLS Version 1.2.

This certificate is trusted by Cloudflare only, so the site works through the domain
(as it should), not by typing the server's IP into a browser.

Now do [section 4](#4-first-start) (first start), then the next step.

### 8.4 Let nginx see real visitor addresses

Behind the proxy every request reaches nginx from a Cloudflare address. Without the next
command all visitors would share a few addresses and hit each other's flood limits:

```bash
cd /opt/shipgate && bash scripts/cloudflare-real-ip.sh
```

It downloads Cloudflare's published ranges, writes `infra/nginx/realip/cloudflare.conf`
and reloads nginx. nginx then takes the visitor's address from the `CF-Connecting-IP`
header, but **only** on connections that really come from Cloudflare, so nobody can fake
an address by connecting to the server directly. Re-run it every few months (Cloudflare
adds ranges now and then); `--remove` undoes it.

Optional, recommended: in Oracle's security list (8.1 step 3), replace the `0.0.0.0/0`
sources for ports 80 and 443 with Cloudflare's ranges (cloudflare.com/ips), so the server
answers web traffic from Cloudflare only.

### 8.5 Check

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://your.domain/     # 200
curl -sSI https://your.domain/ | grep -i '^cf-ray'                  # Cloudflare is in front
$P logs --tail 5 nginx                                              # your own IP, not Cloudflare's
```

The live scan log uses server-sent events with a keep-alive every 15 s, which stays
within Cloudflare's 100-second idle limit.
