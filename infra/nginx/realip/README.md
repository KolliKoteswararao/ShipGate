# Real client address behind a CDN

nginx includes every `*.conf` file in this folder (`infra/nginx/default.conf`).
It is empty unless ShipGate sits behind Cloudflare's proxy (orange cloud).

Generate or refresh the Cloudflare file with:

```bash
bash scripts/cloudflare-real-ip.sh
```

The generated `cloudflare.conf` is not committed, because Cloudflare's address
ranges change now and then. Re-run the script every few months (or from cron).
