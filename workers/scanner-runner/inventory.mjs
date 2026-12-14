#!/usr/bin/env node
// Static repository inventory for ShipGate. Reads files only; never executes,
// installs or builds anything from the scanned repository.
// Usage: node inventory.mjs /work/repo   -> JSON on stdout
import { spawnSync } from "node:child_process";
import { readFileSync, statSync, lstatSync } from "node:fs";
import { join, basename, extname } from "node:path";

const root = process.argv[2] || "/work/repo";
const MAX_FILES = 20000;
const MAX_READ = 512 * 1024;

function git(args) {
  const r = spawnSync("git", ["-C", root, ...args], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return r.status === 0 ? r.stdout : "";
}

function read(rel) {
  try {
    const p = join(root, rel);
    const st = lstatSync(p);
    if (!st.isFile() || st.size > MAX_READ) return null; // never follow symlinks
    return readFileSync(p, "utf8");
  } catch {
    return null;
  }
}

const tracked = git(["ls-files", "-z"]).split("\0").filter(Boolean).slice(0, MAX_FILES);
const commitCount = Number(git(["rev-list", "--all", "--count"]).trim() || 0);
const branchCount = git(["branch", "-r"]).split("\n").filter((l) => l.trim() && !l.includes("->")).length;

// --- env hygiene ----------------------------------------------------------
const envFiles = tracked.filter((f) => /(^|\/)\.env(\.[\w-]+)?$/.test(f) && !/\.(example|sample|template|dist)$/.test(f));
const gitignore = read(".gitignore") || "";
const gitignoreCoversEnv = gitignore
  .split("\n")
  .map((l) => l.trim())
  .some((l) => /^\/?\.env(\*|\.\*|\.local)?$/.test(l) || l === "*.env" || l === ".env*");

// --- manifests ------------------------------------------------------------
const manifests = [];
for (const f of tracked) {
  const b = basename(f);
  if (f.includes("node_modules/")) continue;
  if (b === "package.json") {
    try {
      const j = JSON.parse(read(f) || "{}");
      manifests.push({
        ecosystem: "npm",
        path: f,
        dependencies: Object.keys(j.dependencies || {}),
        dev_dependencies: Object.keys(j.devDependencies || {}),
        versions: { ...(j.dependencies || {}), ...(j.devDependencies || {}) },
      });
    } catch {}
  } else if (b === "requirements.txt") {
    const deps = (read(f) || "")
      .split("\n")
      .map((l) => l.replace(/#.*/, "").trim())
      .filter((l) => l && !l.startsWith("-"))
      .map((l) => l.split(/[<>=!~\[; ]/)[0].toLowerCase())
      .filter(Boolean);
    manifests.push({ ecosystem: "pypi", path: f, dependencies: deps, dev_dependencies: [], versions: {} });
  } else if (b === "Cargo.toml") {
    const text = read(f) || "";
    const deps = [];
    let inDeps = false;
    for (const line of text.split("\n")) {
      const t = line.trim();
      if (t.startsWith("[")) inDeps = /^\[(dev-|build-)?dependencies\]$/.test(t);
      else if (inDeps) {
        const m = /^([A-Za-z0-9_-]+)\s*=/.exec(t);
        if (m) deps.push(m[1]);
      }
    }
    manifests.push({ ecosystem: "crates", path: f, dependencies: deps, dev_dependencies: [], versions: {} });
  }
}

// --- imports (for unused-dependency detection) ----------------------------
const SRC = new Set([".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"]);
const imported = new Set();
let scanned = 0;
for (const f of tracked) {
  if (!SRC.has(extname(f)) || f.includes("node_modules/") || scanned > 5000) continue;
  const text = read(f);
  if (!text) continue;
  scanned++;
  noteImports(text);
}
for (const f of tracked) {
  if (!/\.(css|scss|sass|less)$/.test(f) || f.includes("node_modules/") || scanned > 5000) continue;
  const text = read(f);
  if (!text) continue;
  scanned++;
  noteImports(text);
}
function addPackage(spec) {
  if (spec.startsWith(".") || spec.startsWith("/") || spec.startsWith("node:")) return;
  const parts = spec.split("/");
  imported.add(spec.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0]);
}
function noteImports(text) {
  // import / export-from / dynamic import / require / CSS @import
  const re = /(?:import\s[^'"]*?from\s*|export\s[^'"]*?from\s*|import\s*\(\s*|require\s*\(\s*|import\s+|@import\s+(?:url\(\s*)?)['"]([^'"]+)['"]/g;
  let m;
  while ((m = re.exec(text))) addPackage(m[1].replace(/^~/, ""));
  // Files referenced inside an installed package (e.g. next/font/local src).
  const nm = /node_modules\/((?:@[\w.-]+\/)?[\w.-]+)\//g;
  while ((m = nm.exec(text))) imported.add(m[1]);
}
// Config files reference packages without importing them.
const configText = tracked
  .filter((f) => /(^|\/)(next|vite|tailwind|postcss|babel|jest|vitest|eslint|tsconfig|nuxt|svelte)\.config\.|(^|\/)\.babelrc|(^|\/)\.eslintrc/.test(f))
  .map((f) => read(f) || "")
  .join("\n");
const IMPLICIT = /^(@types\/|typescript$|eslint|prettier|tailwindcss$|postcss$|autoprefixer$|next$|react-dom$|vite$|@vitejs\/|jest$|vitest$|ts-node$|nodemon$|husky$|lint-staged$)/;
const unused = [];
for (const man of manifests.filter((m) => m.ecosystem === "npm")) {
  for (const d of man.dependencies) {
    if (!imported.has(d) && !IMPLICIT.test(d) && !configText.includes(d)) unused.push({ manifest: man.path, name: d });
  }
}

// --- Supabase tables without Row-Level Security ---------------------------
// Matched across ALL Supabase migrations: RLS is often enabled in a later file.
const normTable = (t) => t.replace(/"/g, "").toLowerCase().replace(/^public\./, "");
const createdTables = [];
const rlsTables = new Set();
for (const f of tracked.filter((f) => /(^|\/)supabase\/migrations\/[^/]+\.sql$/.test(f)).slice(0, 500)) {
  const raw = read(f);
  if (!raw) continue;
  // Blank out comments but keep line breaks so line numbers stay right.
  const text = raw.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " ")).replace(/--[^\n]*/g, "");
  const ident = '((?:"?\\w+"?\\.)?"?\\w+"?)';
  for (const m of text.matchAll(new RegExp(`create\\s+(?:unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?${ident}`, "gi"))) {
    createdTables.push({ file: f, line: text.slice(0, m.index).split("\n").length, table: normTable(m[1]) });
  }
  for (const m of text.matchAll(new RegExp(`alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?${ident}\\s+enable\\s+row\\s+level\\s+security`, "gi"))) {
    rlsTables.add(normTable(m[1]));
  }
}
const supabaseNoRls = createdTables.filter((t) => !rlsTables.has(t.table)).slice(0, 50);

// --- starter / demo / seed routes -----------------------------------------
const demoRoutes = tracked.filter((f) =>
  /(^|\/)(pages\/api\/hello\.[jt]sx?|app\/api\/hello\/route\.[jt]s|(pages|app)\/api\/(seed|demo|test|reset)(\/route)?\.[jt]sx?|routes\/(seed|demo)\.[jt]s)$/.test(f),
);

// --- rate limiting libraries ----------------------------------------------
const RATE_LIBS = ["express-rate-limit", "rate-limiter-flexible", "@upstash/ratelimit", "express-slow-down", "slowapi", "django-ratelimit", "flask-limiter", "tower_governor", "governor", "@nestjs/throttler", "hono-rate-limiter"];
const allDeps = manifests.flatMap((m) => [...m.dependencies, ...m.dev_dependencies]);
const rateLimitLibs = RATE_LIBS.filter((l) => allDeps.includes(l));

let sizeBytes = 0;
for (const f of tracked.slice(0, 5000)) {
  try {
    sizeBytes += statSync(join(root, f)).size;
  } catch {}
}

process.stdout.write(
  JSON.stringify({
    tracked_file_count: tracked.length,
    commit_count: commitCount,
    remote_branch_count: branchCount,
    size_bytes_sampled: sizeBytes,
    tracked_env_files: envFiles,
    gitignore_present: gitignore.length > 0,
    gitignore_covers_env: gitignoreCoversEnv,
    manifests,
    unused_dependencies: unused.slice(0, 50),
    demo_routes: demoRoutes,
    supabase_tables_without_rls: supabaseNoRls,
    policy_file: read(".shipgateignore"),
    rate_limit_libraries: rateLimitLibs,
    lockfiles: tracked.filter((f) => /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|Pipfile\.lock|go\.sum|requirements\.txt)$/.test(f)),
  }),
);
