// ShipGate auth-sim-worker: deterministic 2-user BOLA / IDOR / RLS verification.
//
// Input : one JSON document on stdin (credentials never travel in argv/env).
// Output: one JSON document on stdout. Logs go to stderr.
//
// Steps (the ShipGate protocol):
//  1. SSRF validation happens in the API before this container starts; the
//     container only resolves the vetted target (docker --add-host + --dns).
//  2. Unauthenticated Supabase REST probe with the public anon key (read-only).
//  3. Context A logs in and discovers resource URLs it owns.
//  4. Context B logs in and replays GET (PATCH/DELETE only when explicitly
//     allowed, and only against A's dummy test records) on A's resources.
//  5. Anonymous replay of the same GETs.
//  6. Redacted proof: no tokens, cookies, emails or field values are emitted.
import { chromium, type APIRequestContext, type Browser, type BrowserContext } from "playwright";
import { createHash, X509Certificate } from "node:crypto";
import { spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";

interface Creds {
  email: string;
  password: string;
}
interface Input {
  target_url: string;
  login_path?: string;
  user_a?: Creds;
  user_b?: Creds;
  supabase?: { url: string; anon_key: string };
  allow_mutation?: boolean;
  timeout_ms?: number;
  /**
   * Development/staging only: a private CA the target's certificate chains to.
   * The API sends it only when SCAN_DEV_CA_FILE is set, which its config
   * refuses in production. Trusted precisely (this one CA), never "ignore
   * certificate errors".
   */
  dev_ca_pem?: string;
}
interface Finding {
  kind: "bola_cross_user" | "unauthenticated_resource" | "supabase_anon_read" | "bola_cross_user_write";
  severity: "critical" | "high";
  method: string;
  path: string;
  proof: Record<string, unknown>;
}
interface Output {
  ok: boolean;
  steps: { step: number; name: string; status: "ran" | "skipped" | "failed"; detail: string }[];
  findings: Finding[];
  resources_tested: number;
  /** Flags (never values) of the cookies the app set at login. */
  session_cookies: { name: string; http_only: boolean; secure: boolean; same_site: string }[];
}

const SEED_PATHS = [
  "/api/me", "/api/user", "/api/users/me", "/api/profile", "/api/notes", "/api/projects", "/api/orders",
  "/api/todos", "/api/posts", "/api/items", "/api/documents", "/api/invoices", "/api/files", "/api/messages",
];
const ID_SEGMENT = /^(\d{1,19}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24})$/i;
const log = (m: string) => process.stderr.write(`[auth-sim] ${m}\n`);

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

const fingerprint = (body: string) => createHash("sha256").update(body).digest("hex").slice(0, 16);

/** Shape-only view of a JSON value: keys and types, ids kept, every other value dropped. */
function redactShape(v: unknown, depth = 0): unknown {
  if (depth > 3) return "…";
  if (Array.isArray(v)) return v.length ? [redactShape(v[0], depth + 1), `(${v.length} items)`] : [];
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>).slice(0, 25)) {
      out[k] = /^(id|_id|uuid)$/i.test(k) && (typeof val === "number" || typeof val === "string") ? val : redactShape(val, depth + 1);
    }
    return out;
  }
  return typeof v === "string" ? "<string>" : typeof v;
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** Browser contexts may only talk to the vetted target origin: page scripts can
 * never reach other hosts (internal networks, metadata endpoints, trackers). */
async function scopedContext(browser: Browser, base: URL, timeout: number): Promise<BrowserContext> {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: false, javaScriptEnabled: true, serviceWorkers: "block" });
  ctx.setDefaultTimeout(timeout);
  await ctx.route("**/*", (route) => {
    let origin = "";
    try {
      origin = new URL(route.request().url()).origin;
    } catch {
      origin = "";
    }
    return origin === base.origin ? route.continue() : route.abort("blockedbyclient");
  });
  return ctx;
}

async function login(browser: Browser, base: URL, loginPath: string, creds: Creds, timeout: number, out?: Output): Promise<{ ctx: BrowserContext; landing: string | null }> {
  const ctx = await scopedContext(browser, base, timeout);
  const page = await ctx.newPage();
  await page.goto(new URL(loginPath, base).toString(), { waitUntil: "domcontentloaded" });
  // Single-page apps attach their submit handler only once their scripts have
  // run; typing into the form before that submits nothing (or a native GET).
  await page.waitForLoadState("networkidle", { timeout }).catch(() => undefined);
  await page.locator('input[type="email"], input[name="email"], input[name="username"], input[autocomplete="username"]').first().fill(creds.email);
  await page.locator('input[type="password"]').first().fill(creds.password);
  const submit = page.locator('button[type="submit"], input[type="submit"], button:has-text("Sign in"), button:has-text("Log in")').first();
  await Promise.all([page.waitForLoadState("networkidle").catch(() => undefined), submit.click()]);
  await page.waitForTimeout(500);
  // Where the app sends a user after signing in (usually its dashboard): the
  // pages there load the user's own data, which is what the replay needs.
  let landing: string | null = null;
  try {
    const u = new URL(page.url());
    if (u.origin === base.origin && u.pathname !== new URL(loginPath, base).pathname) landing = u.toString();
  } catch {
    landing = null;
  }
  const cookies = await ctx.cookies(base.origin);
  if (out && out.session_cookies.length === 0) {
    out.session_cookies = cookies.slice(0, 10).map((c) => ({ name: c.name.slice(0, 64), http_only: c.httpOnly, secure: c.secure, same_site: c.sameSite }));
  }
  if (cookies.length === 0) {
    const storage = await page.evaluate(() => Object.keys(window.localStorage)).catch(() => [] as string[]);
    if (storage.length === 0) throw new Error("login produced no session cookie or storage");
  }
  await page.close();
  return { ctx, landing };
}

/** Same-origin GET JSON endpoints visible to `req` that expose an object id. */
async function discoverOwned(req: APIRequestContext, base: URL, extra: string[]): Promise<Map<string, string>> {
  const owned = new Map<string, string>(); // path -> body fingerprint
  const candidates = new Set<string>([...SEED_PATHS, ...extra]);
  for (const p of candidates) {
    if (owned.size >= 10) break;
    const res = await req.get(new URL(p, base).toString(), { failOnStatusCode: false, maxRedirects: 0 }).catch(() => undefined);
    if (!res || res.status() !== 200) continue;
    const text = await res.text();
    const json = parseJson(text);
    const segs = p.split("/").filter(Boolean);
    // An id anywhere in the path scopes the response to an object User A
    // owns (/api/v1/orgs/<org-id>/projects): exactly what User B must not read.
    if (segs.some((seg) => ID_SEGMENT.test(seg))) {
      owned.set(p, fingerprint(text));
      continue;
    }
    const items = Array.isArray(json) ? json : json && typeof json === "object" ? Object.values(json as object).find(Array.isArray) : undefined;
    for (const item of (items as unknown[] | undefined)?.slice(0, 3) ?? []) {
      const id = item && typeof item === "object" ? (item as Record<string, unknown>).id ?? (item as Record<string, unknown>)._id : undefined;
      if (typeof id !== "number" && typeof id !== "string") continue;
      const detail = `${p.replace(/\/$/, "")}/${encodeURIComponent(String(id))}`;
      const d = await req.get(new URL(detail, base).toString(), { failOnStatusCode: false, maxRedirects: 0 }).catch(() => undefined);
      if (d && d.status() === 200) owned.set(detail, fingerprint(await d.text()));
    }
  }
  return owned;
}

async function supabaseProbe(input: Input, out: Output) {
  const sb = input.supabase;
  if (!sb) {
    out.steps.push({ step: 2, name: "unauthenticated_supabase_probe", status: "skipped", detail: "no public Supabase config detected" });
    return;
  }
  const headers = { apikey: sb.anon_key, Authorization: `Bearer ${sb.anon_key}` };
  const root = await fetch(new URL("/rest/v1/", sb.url), { headers, redirect: "manual" }).catch(() => undefined);
  if (!root || root.status !== 200) {
    out.steps.push({ step: 2, name: "unauthenticated_supabase_probe", status: "ran", detail: `schema not exposed (HTTP ${root?.status ?? "error"})` });
    return;
  }
  const spec = (await root.json().catch(() => ({}))) as { paths?: Record<string, unknown> };
  const tables = Object.keys(spec.paths ?? {}).filter((p) => /^\/[A-Za-z0-9_]+$/.test(p)).slice(0, 15);
  let exposed = 0;
  for (const t of tables) {
    const r = await fetch(new URL(`/rest/v1${t}?select=*&limit=1`, sb.url), { headers, redirect: "manual" }).catch(() => undefined);
    if (!r || r.status !== 200) continue;
    const rows = (await r.json().catch(() => [])) as unknown[];
    if (Array.isArray(rows) && rows.length > 0) {
      exposed++;
      out.findings.push({
        kind: "supabase_anon_read",
        severity: "critical",
        method: "GET",
        path: `/rest/v1${t}?limit=1`,
        proof: { table: t.slice(1), anon_status: 200, rows_returned: rows.length, columns: Object.keys((rows[0] as object) ?? {}) },
      });
    }
  }
  out.steps.push({ step: 2, name: "unauthenticated_supabase_probe", status: "ran", detail: `${tables.length} tables listed, ${exposed} readable with the anon key` });
}

const DEV_CA_FILE = "/tmp/sg-dev-ca.pem";

/**
 * Validates the staging CA and returns the base64 SHA-256 of its public key,
 * the form Chromium's --ignore-certificate-errors-spki-list expects. That flag
 * only accepts a chain containing this exact key (the staging edge sends its
 * leaf plus this CA); every other certificate error still fails.
 */
function devCaSpki(pem: string): string {
  const cert = new X509Certificate(pem);
  if (!cert.ca) throw new Error("dev CA is not a CA certificate");
  const der = cert.publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("base64");
}

async function main() {
  const raw = await readStdin();
  const input = JSON.parse(raw) as Input;
  // Node's own TLS (the replay requests) reads extra roots only at start-up:
  // re-run this script once with NODE_EXTRA_CA_CERTS pointing at the dev CA.
  if (input.dev_ca_pem && process.env.NODE_EXTRA_CA_CERTS !== DEV_CA_FILE) {
    devCaSpki(input.dev_ca_pem);
    writeFileSync(DEV_CA_FILE, input.dev_ca_pem, { mode: 0o600 });
    const r = spawnSync(process.execPath, [process.argv[1] ?? "/app/dist/simulate_bola.js"], {
      input: raw,
      stdio: ["pipe", "inherit", "inherit"],
      env: { ...process.env, NODE_EXTRA_CA_CERTS: DEV_CA_FILE },
    });
    process.exit(r.status ?? 1);
  }
  const chromiumArgs = ["--disable-dev-shm-usage", "--no-first-run"];
  if (input.dev_ca_pem) chromiumArgs.push(`--ignore-certificate-errors-spki-list=${devCaSpki(input.dev_ca_pem)}`);
  const out: Output = { ok: true, steps: [], findings: [], resources_tested: 0, session_cookies: [] };
  const base = new URL(input.target_url);
  const timeout = Math.min(input.timeout_ms ?? 20000, 60000);
  out.steps.push({ step: 1, name: "ssrf_validation", status: "ran", detail: "target vetted by the ShipGate API; container DNS pinned to vetted addresses" });

  await supabaseProbe(input, out);

  if (!input.user_a || !input.user_b) {
    for (const [n, name] of [[3, "user_a_context"], [4, "user_b_cross_tenant_replay"], [5, "anonymous_replay"]] as const) {
      out.steps.push({ step: n, name, status: "skipped", detail: "no staging test credentials configured" });
    }
  } else {
    const browser = await chromium.launch({ args: chromiumArgs });
    try {
      const loginPath = input.login_path ?? "/login";
      const { ctx: ctxA, landing } = await login(browser, base, loginPath, input.user_a, timeout, out);
      const seen: string[] = [];
      const pageA = await ctxA.newPage();
      pageA.on("response", (r) => {
        const u = new URL(r.url());
        if (u.origin === base.origin && r.request().method() === "GET" && /json/.test(r.headers()["content-type"] ?? "")) seen.push(u.pathname);
      });
      for (const url of [base.toString(), ...(landing ? [landing] : [])]) {
        await pageA.goto(url, { waitUntil: "networkidle" }).catch(() => undefined);
      }
      const owned = await discoverOwned(ctxA.request, base, seen);
      out.resources_tested = owned.size;
      out.steps.push({ step: 3, name: "user_a_context", status: "ran", detail: `discovered ${owned.size} resource(s) owned by User A` });

      const { ctx: ctxB } = await login(browser, base, loginPath, input.user_b, timeout);
      let crossHits = 0;
      for (const [path, fpA] of owned) {
        const r = await ctxB.request.get(new URL(path, base).toString(), { failOnStatusCode: false, maxRedirects: 0 });
        const body = await r.text();
        if (r.status() === 200 && fingerprint(body) === fpA) {
          crossHits++;
          out.findings.push({
            kind: "bola_cross_user",
            severity: "critical",
            method: "GET",
            path,
            proof: { actor: "User B", owner: "User A", status: 200, identical_to_owner_response: true, body_sha256_16: fpA, shape: redactShape(parseJson(body)) },
          });
        }
        if (input.allow_mutation && r.status() === 200) {
          const w = await ctxB.request.fetch(new URL(path, base).toString(), { method: "PATCH", data: {}, failOnStatusCode: false, maxRedirects: 0 });
          if (w.status() >= 200 && w.status() < 300) {
            out.findings.push({ kind: "bola_cross_user_write", severity: "critical", method: "PATCH", path, proof: { actor: "User B", owner: "User A", status: w.status(), payload: "{} (empty, no data changed)" } });
          }
        }
      }
      out.steps.push({ step: 4, name: "user_b_cross_tenant_replay", status: "ran", detail: `${crossHits} of ${owned.size} User A resource(s) readable by User B` });

      const anon = await scopedContext(browser, base, timeout);
      let anonHits = 0;
      for (const [path, fpA] of owned) {
        const r = await anon.request.get(new URL(path, base).toString(), { failOnStatusCode: false, maxRedirects: 0 });
        const body = await r.text();
        if (r.status() === 200 && fingerprint(body) === fpA) {
          anonHits++;
          out.findings.push({
            kind: "unauthenticated_resource",
            severity: "critical",
            method: "GET",
            path,
            proof: { actor: "anonymous", owner: "User A", status: 200, identical_to_owner_response: true, body_sha256_16: fpA, shape: redactShape(parseJson(body)) },
          });
        }
      }
      out.steps.push({ step: 5, name: "anonymous_replay", status: "ran", detail: `${anonHits} of ${owned.size} resource(s) readable with no credentials` });
      await Promise.all([ctxA.close(), ctxB.close(), anon.close()]);
    } catch (e) {
      out.ok = false;
      out.steps.push({ step: 3, name: "user_login", status: "failed", detail: e instanceof Error ? e.message.slice(0, 200) : "login failed" });
    } finally {
      await browser.close();
    }
  }
  out.steps.push({ step: 6, name: "redacted_proof", status: "ran", detail: "tokens, cookies, emails and field values stripped; container destroyed by the API after exit" });
  process.stdout.write(JSON.stringify(out));
}

main().catch((e) => {
  log(e instanceof Error ? e.message : String(e));
  process.stdout.write(JSON.stringify({ ok: false, steps: [], findings: [], resources_tested: 0, session_cookies: [] }));
  process.exitCode = 0;
});
