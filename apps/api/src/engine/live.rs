//! Live HTTP probes against the vetted target, made from the API process with
//! the SSRF-pinned client (fixed IPs, no redirects, no proxy, short timeouts).
//! Probes are read-only: GET/HEAD/OPTIONS plus a GraphQL introspection POST.

use std::collections::BTreeSet;

use base64::Engine;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use serde::Serialize;
use url::Url;

use crate::middleware::ssrf_guard::{self, PublicTarget};

pub const HOSTILE_ORIGIN: &str = "https://evil-audit.example";
const MAX_BODY: usize = 2 * 1024 * 1024;
const MAX_SCRIPTS: usize = 8;

#[derive(Debug, Clone)]
pub struct Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }
    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect()
    }
}

#[derive(Clone)]
pub struct Live {
    pub target: PublicTarget,
    pub client: Client,
}

#[derive(Debug, Clone, Serialize)]
pub struct Script {
    pub path: String,
    pub source_map_exposed: Option<String>,
}

/// Everything the live checks need, gathered once per scan.
#[derive(Debug, Clone)]
pub struct LiveSnapshot {
    pub https: bool,
    pub root: Response,
    pub scripts: Vec<Script>,
    /// Concatenated same-origin JS + inline HTML, for secret detection.
    pub client_code: String,
    pub supabase: Option<(String, String)>,
}

async fn read_capped(mut resp: reqwest::Response) -> String {
    let mut buf: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = MAX_BODY.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if buf.len() >= MAX_BODY {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

impl Live {
    pub fn new(target: PublicTarget) -> reqwest::Result<Self> {
        let client = ssrf_guard::pinned_client(&target)?;
        Ok(Self { target, client })
    }

    pub fn base(&self) -> &Url {
        &self.target.url
    }

    /// Resolves `path` against the target; refuses anything off-origin.
    pub fn url(&self, path: &str) -> Option<Url> {
        let u = self.base().join(path).ok()?;
        (u.origin() == self.base().origin()).then_some(u)
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        headers: &[(&'static str, &str)],
        body: Option<String>,
    ) -> Option<Response> {
        let url = self.url(path)?;
        let mut req = self.client.request(method, url);
        for (k, v) in headers {
            if let (Ok(n), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                req = req.header(n, val);
            }
        }
        if let Some(b) = body {
            req = req.header("content-type", "application/json").body(b);
        }
        let resp = req.send().await.ok()?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = read_capped(resp).await;
        Some(Response {
            status,
            headers,
            body,
        })
    }

    pub async fn get(&self, path: &str) -> Option<Response> {
        self.request(Method::GET, path, &[], None).await
    }

    pub async fn snapshot(&self) -> Option<LiveSnapshot> {
        let root = self.get(self.base().path()).await?;
        let mut client_code = root.body.clone();
        let mut scripts = Vec::new();
        for src in script_srcs(&root.body).into_iter().take(MAX_SCRIPTS) {
            let Some(u) = self.url(&src) else { continue };
            let Some(js) = self.get(u.path()).await else {
                continue;
            };
            if !js.status.is_success() {
                continue;
            }
            let map_ref = source_map_ref(&js.body).unwrap_or_else(|| format!("{}.map", u.path()));
            let mut exposed = None;
            if let Some(mu) = u.join(&map_ref).ok().filter(|m| m.origin() == u.origin()) {
                if let Some(m) = self.get(mu.path()).await {
                    if m.status.is_success() && m.body.contains("\"mappings\"") {
                        exposed = Some(mu.path().to_string());
                    }
                }
            }
            client_code.push('\n');
            client_code.push_str(&js.body);
            scripts.push(Script {
                path: u.path().to_string(),
                source_map_exposed: exposed,
            });
        }
        let supabase = detect_supabase(&client_code);
        Some(LiveSnapshot {
            https: self.base().scheme() == "https",
            root,
            scripts,
            client_code,
            supabase,
        })
    }
}

/// `<script src="...">` values (same-origin filtering happens in the caller).
pub fn script_srcs(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(i) = lower[pos..].find("<script") {
        let start = pos + i;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e)
            .unwrap_or(lower.len());
        let tag = &html[start..end];
        if let Some(s) = attr(tag, "src") {
            if !out.contains(&s) {
                out.push(s);
            }
        }
        pos = end.max(start + 7);
        if pos >= lower.len() {
            break;
        }
    }
    out
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let i = lower.find(&format!("{name}="))? + name.len() + 1;
    let rest = &tag[i..];
    let (q, rest) = match rest.chars().next()? {
        c @ ('"' | '\'') => (c, &rest[1..]),
        _ => (' ', rest),
    };
    let v: String = rest.chars().take_while(|c| *c != q && *c != '>').collect();
    (!v.is_empty()).then_some(v)
}

pub fn source_map_ref(js: &str) -> Option<String> {
    let i = js.rfind("sourceMappingURL=")?;
    let v: String = js[i + 17..]
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '*')
        .collect();
    (!v.is_empty() && !v.starts_with("data:")).then_some(v)
}

/// Supabase project URL + anon key embedded in client code (both are public
/// by design; they are what the RLS probe uses).
pub fn detect_supabase(code: &str) -> Option<(String, String)> {
    let i = code.find(".supabase.co")?;
    let start = code[..i].rfind("https://")?;
    let url = &code[start..i + 12];
    let sub = &url[8..url.len() - 12];
    if sub.is_empty() || !sub.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    let key = jwts(code)
        .into_iter()
        .find(|j| jwt_claim(j, "role").as_deref() == Some("anon"))?;
    Some((url.to_string(), key))
}

/// JWT-shaped tokens in text.
pub fn jwts(text: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for (i, _) in text.match_indices("eyJ") {
        let tok: String = text[i..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        if tok.split('.').count() == 3 && tok.len() > 30 {
            out.insert(tok);
        }
    }
    out.into_iter().collect()
}

pub fn jwt_part(token: &str, idx: usize) -> Option<serde_json::Value> {
    let part = token.split('.').nth(idx)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn jwt_claim(token: &str, claim: &str) -> Option<String> {
    jwt_part(token, 1)?.get(claim)?.as_str().map(str::to_string)
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyHit {
    pub kind: &'static str,
    pub preview: String,
    pub critical: bool,
}

/// Secret-key patterns that must never ship to a browser.
pub fn client_secrets(code: &str) -> Vec<KeyHit> {
    const PREFIXES: &[(&str, &str, usize, bool)] = &[
        ("sk_live_", "Stripe secret key", 20, true),
        ("rk_live_", "Stripe restricted key", 20, true),
        ("sk_test_", "Stripe test secret key", 20, false),
        ("ghp_", "GitHub personal access token", 36, true),
        ("github_pat_", "GitHub fine-grained token", 40, true),
        ("xoxb-", "Slack bot token", 20, true),
        ("xoxp-", "Slack user token", 20, true),
        ("AKIA", "AWS access key id", 16, true),
        ("sk-ant-", "Anthropic API key", 30, true),
        ("sk-proj-", "OpenAI project key", 30, true),
    ];
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (prefix, kind, min, critical) in PREFIXES {
        for (i, _) in code.match_indices(prefix) {
            let tail: String = code[i + prefix.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if tail.len() >= *min {
                let full = format!("{prefix}{tail}");
                if seen.insert(full.clone()) {
                    out.push(KeyHit {
                        kind,
                        preview: super::types::redact_secret(&full),
                        critical: *critical,
                    });
                }
            }
        }
    }
    for j in jwts(code) {
        if jwt_claim(&j, "role").as_deref() == Some("service_role") && seen.insert(j.clone()) {
            out.push(KeyHit {
                kind: "Supabase service_role key (bypasses all RLS)",
                preview: super::types::redact_secret(&j),
                critical: true,
            });
        }
    }
    out
}

/// Common stack-trace / debug-page fingerprints.
pub fn looks_like_stack_trace(body: &str) -> Option<&'static str> {
    const SIGS: &[(&str, &str)] = &[
        ("Traceback (most recent call last)", "Python traceback"),
        ("Werkzeug Debugger", "Werkzeug interactive debugger"),
        ("django.core.exceptions", "Django debug page"),
        ("Whoops! There was an error", "Laravel Whoops page"),
        ("Illuminate\\", "Laravel stack trace"),
        ("at Object.<anonymous>", "Node.js stack trace"),
        ("node:internal/", "Node.js stack trace"),
        ("    at ", "JavaScript stack trace"),
        ("Exception in thread \"main\"", "Java stack trace"),
        ("panicked at", "Rust panic message"),
        ("goroutine 1 [running]", "Go panic trace"),
    ];
    SIGS.iter()
        .find(|(s, _)| body.contains(s))
        .map(|(_, n)| *n)
        .filter(|n| {
            // "    at " alone is weak; require a file:line:col shape with it.
            *n != "JavaScript stack trace" || body.contains(".js:")
        })
}

#[derive(Debug, Clone, Serialize)]
pub struct CookieFlags {
    pub name: String,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<String>,
}

pub fn parse_set_cookie(h: &str) -> CookieFlags {
    let mut parts = h.split(';');
    let name = parts
        .next()
        .and_then(|kv| kv.split('=').next())
        .unwrap_or_default()
        .trim()
        .chars()
        .take(64)
        .collect();
    let mut f = CookieFlags {
        name,
        http_only: false,
        secure: false,
        same_site: None,
    };
    for p in parts {
        let p = p.trim();
        let lower = p.to_ascii_lowercase();
        if lower == "httponly" {
            f.http_only = true;
        } else if lower == "secure" {
            f.secure = true;
        } else if let Some(v) = lower.strip_prefix("samesite=") {
            f.same_site = Some(v.to_string());
        }
    }
    f
}

/// Cookie names that carry a session/auth credential.
pub fn is_session_cookie(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "sid",
        "session",
        "sess",
        "auth",
        "token",
        "jwt",
        "access",
        "refresh",
        "connect.sid",
    ]
    .iter()
    .any(|k| n == *k || n.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_scripts_and_maps() {
        let html = r#"<html><script src="/public/app.js"></script><SCRIPT type=module src='/a.js'></SCRIPT><script>inline()</script>"#;
        assert_eq!(script_srcs(html), vec!["/public/app.js", "/a.js"]);
        assert_eq!(
            source_map_ref("x();\n//# sourceMappingURL=app.js.map\n").as_deref(),
            Some("app.js.map")
        );
        assert_eq!(
            source_map_ref("//# sourceMappingURL=data:application/json;base64,xx"),
            None
        );
    }

    /// Builds an unsigned test JWT at runtime (no token literal in source).
    fn fake_jwt(payload: &str) -> String {
        let e = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!(
            "{}.{}.{}",
            e(r#"{"alg":"HS256"}"#),
            e(payload),
            e("signature-signature")
        )
    }

    #[test]
    fn detects_client_side_secret_keys_without_keeping_them() {
        let svc = fake_jwt(r#"{"role":"service_role"}"#);
        let code = format!("const k='sk_live_{}'; const s='{svc}';", "a".repeat(24));
        let hits = client_secrets(&code);
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|h| h.critical));
        assert!(hits.iter().all(|h| !h.preview.contains("aaaaaaaaaaaa")));
    }

    #[test]
    fn supabase_anon_config_is_detected() {
        let anon = fake_jwt(r#"{"role":"anon"}"#);
        let code = format!("createClient('https://abcdefghij.supabase.co','{anon}')");
        let (u, k) = detect_supabase(&code).unwrap();
        assert_eq!(u, "https://abcdefghij.supabase.co");
        assert_eq!(k, anon);
    }

    #[test]
    fn cookie_flags_and_stack_traces() {
        let c = parse_set_cookie("sid=abc; Path=/; SameSite=Lax");
        assert!(!c.http_only && !c.secure && is_session_cookie(&c.name));
        assert_eq!(c.same_site.as_deref(), Some("lax"));
        assert!(
            looks_like_stack_trace("TypeError: x\n    at handler (/app/server.js:91:13)").is_some()
        );
        assert!(looks_like_stack_trace("all good").is_none());
    }
}
