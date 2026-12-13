// Client bundle for Acme Notes
const STRIPE_KEY = "__STRIPE_LIVE__";
const NEXT_PUBLIC_SUPABASE_SERVICE_ROLE = "__SUPABASE_SERVICE_JWT__";
function render() {
  document.getElementById("out").innerHTML = location.hash.slice(1);
  eval(localStorage.getItem("plugin") || "");
}
async function login(email, password) {
  const r = await fetch("/api/login", { method: "POST", body: JSON.stringify({ email, password }) });
  const t = await r.json();
  localStorage.setItem("token", t.token);
}
window.acme = { render, login, STRIPE_KEY, NEXT_PUBLIC_SUPABASE_SERVICE_ROLE };
//# sourceMappingURL=app.js.map
