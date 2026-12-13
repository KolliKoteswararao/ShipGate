// Acme Notes — DELIBERATELY VULNERABLE fixture server (no dependencies).
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 4000);
const ROOT = __dirname;
const users = {
  "alice@acme.test": { id: 1, password: crypto.createHash("md5").update("alice-pass-123").digest("hex"), email: "alice@acme.test" },
  "bob@acme.test": { id: 2, password: crypto.createHash("md5").update("bob-pass-123").digest("hex"), email: "bob@acme.test" },
};
const notes = {
  101: { id: 101, owner: 1, title: "Alice private note", body: "alice@acme.test secret plans" },
  202: { id: 202, owner: 2, title: "Bob private note", body: "bob@acme.test secret plans" },
};
const sessions = {};

function send(res, status, body, headers = {}) {
  const data = typeof body === "string" ? body : JSON.stringify(body);
  res.writeHead(status, { "Content-Type": typeof body === "string" ? "text/html" : "application/json", ...headers });
  res.end(data);
}

function readBody(req) {
  return new Promise((resolve) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => resolve(b));
  });
}

function currentUser(req) {
  const m = /sid=([a-f0-9]+)/.exec(req.headers.cookie || "");
  return m ? sessions[m[1]] : undefined;
}

const server = http.createServer(async (req, res) => {
  // CORS: reflect any origin with credentials (check 10)
  if (req.headers.origin) {
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE");
  }
  res.setHeader("X-Powered-By", "Express 4.16.0");
  if (req.method === "OPTIONS") return send(res, 204, "");
  const url = new URL(req.url, "http://localhost");
  try {
    if (url.pathname === "/") {
      return send(res, 200, `<!doctype html><html><head><title>Acme Notes</title></head><body>
<h1>Acme Notes</h1><a href="/login">Login</a><script src="/app.js"></script></body></html>`);
    }
    if (url.pathname === "/login") return send(res, 200, `<form method="post" action="/api/login"><input type="email" name="email"><input type="password" name="password"><button type="submit">Sign in</button></form>`);
    if (url.pathname === "/api/login" && req.method === "POST") {
      const raw = await readBody(req);
      const body = raw.startsWith("{") ? JSON.parse(raw) : Object.fromEntries(new URLSearchParams(raw));
      const u = users[body.email];
      const hash = crypto.createHash("md5").update(String(body.password || "")).digest("hex");
      if (!u || u.password !== hash) return send(res, 401, { error: "bad credentials" });
      const sid = crypto.randomBytes(16).toString("hex");
      sessions[sid] = u;
      // Missing HttpOnly / Secure / SameSite (check 4)
      return send(res, 200, { ok: true, id: u.id }, { "Set-Cookie": `sid=${sid}; Path=/` });
    }
    if (url.pathname === "/api/notes" && req.method === "GET") {
      const u = currentUser(req);
      if (!u) return send(res, 401, { error: "login required" });
      return send(res, 200, Object.values(notes).filter((n) => n.owner === u.id));
    }
    const noteMatch = /^\/api\/notes\/(\d+)$/.exec(url.pathname);
    if (noteMatch) {
      // BOLA: no ownership or even authentication check (check 5)
      const n = notes[noteMatch[1]];
      return n ? send(res, 200, n) : send(res, 404, { error: "not found" });
    }
    if (url.pathname === "/admin" || url.pathname === "/api/admin/users") {
      // Admin with no auth (check 3)
      return send(res, 200, url.pathname === "/admin" ? "<h1>Admin Dashboard</h1><p>Manage users</p>" : Object.values(users));
    }
    if (url.pathname === "/graphql" && req.method === "POST") {
      const q = await readBody(req);
      if (q.includes("__schema")) return send(res, 200, { data: { __schema: { queryType: { name: "Query" }, types: [{ name: "Note" }] } } });
      return send(res, 200, { data: null });
    }
    // Static files straight from the repo root: exposes .env, .git, source maps (checks 12, 15)
    const file = path.join(ROOT, url.pathname.startsWith("/app.js") ? "public" : "", decodeURIComponent(url.pathname));
    if (file.startsWith(ROOT) && fs.existsSync(file) && fs.statSync(file).isFile()) {
      const type = file.endsWith(".js") ? "application/javascript" : "text/plain";
      return send(res, 200, fs.readFileSync(file, "utf8"), { "Content-Type": type });
    }
    if (url.pathname.includes("%") || url.pathname.startsWith("/api/")) throw new TypeError("Cannot read properties of undefined (reading 'id')");
    return send(res, 404, "Not found");
  } catch (err) {
    // Stack trace leak (check 12)
    return send(res, 500, `<pre>${err.stack}</pre>`);
  }
});

server.listen(PORT, "0.0.0.0", () => console.log(`Acme Notes (vulnerable fixture) on :${PORT}`));
