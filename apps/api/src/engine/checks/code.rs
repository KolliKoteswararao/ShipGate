//! Checks driven mainly by source rules, each topped up with live evidence:
//! 3 admin routes, 4 authentication, 6 forms, 7 XSS, 9 API endpoints,
//! 16 database security and 17 password hashing.

use reqwest::Method;
use serde_json::json;

use super::{add_rules, ScanCtx, Sources};
use crate::engine::live::{is_session_cookie, jwt_part, jwts, parse_set_cookie};
use crate::engine::types::{CheckKey, CheckResult, FindingDraft, Severity};

/// Checks whose evidence is source code only (6, 16, 17).
pub async fn rules_only(ctx: &ScanCtx, key: CheckKey) -> CheckResult {
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    add_rules(ctx, key, &mut r, &mut src).await;
    src.finish(r, "this check reads source code and needs the repository")
}

pub async fn admin_routes(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::AdminRoutes;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    add_rules(ctx, key, &mut r, &mut src).await;
    if ctx.has_url() {
        match ctx.nuclei().await {
            Ok(hits) => {
                src.ran("nuclei");
                let mine: Vec<_> = hits.iter().filter(|h| h.check == key.key()).collect();
                ctx.log(
                    key,
                    format!("nuclei: {} unauthenticated admin surface(s)", mine.len()),
                )
                .await;
                for h in mine {
                    r.findings.push(
                        FindingDraft::fail(key, Severity::Critical, format!("Admin surface {} is reachable without logging in", h.matched_path))
                            .impact("Anyone on the internet can open your admin area or admin API and see or change other users' data.")
                            .fix("Require an authenticated session AND an admin role on the server for every admin page and API route; return 404 to everyone else.")
                            .proof(json!({ "source": "nuclei", "template": h.template_id, "path": h.matched_path, "request": "GET without credentials", "response": "200 with admin content" })),
                    );
                }
            }
            Err(e) => src.failed("nuclei", &e),
        }
    }
    src.finish(r, "no repository or live URL to inspect")
}

pub async fn authentication(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::Authentication;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    add_rules(ctx, key, &mut r, &mut src).await;

    if ctx.has_url() {
        let mut cookies: Vec<(String, bool, bool, String)> = Vec::new();
        if let Some(snap) = ctx.snapshot().await {
            src.ran("live-headers");
            for h in snap.root.set_cookies() {
                let c = parse_set_cookie(&h);
                cookies.push((
                    c.name,
                    c.http_only,
                    c.secure,
                    c.same_site.unwrap_or_default(),
                ));
                for token in jwts(&h) {
                    let alg = jwt_part(&token, 0)
                        .and_then(|h| h.get("alg").and_then(|a| a.as_str()).map(str::to_string));
                    if alg
                        .as_deref()
                        .is_some_and(|a| a.eq_ignore_ascii_case("none"))
                    {
                        r.findings.push(
                            FindingDraft::fail(key, Severity::Critical, "Session JWT uses alg \"none\" (unsigned)")
                                .impact("Unsigned tokens can be forged by anyone to log in as any user.")
                                .fix("Sign tokens with HS256/RS256 and pin the accepted algorithm list when verifying.")
                                .proof(json!({ "source": "live-headers", "jwt_alg": "none" })),
                        );
                    }
                }
            }
        }
        if ctx.auth.is_some() {
            match ctx.auth_sim().await {
                Ok(rep) => {
                    src.ran("auth-sim");
                    for c in &rep.session_cookies {
                        cookies.push((
                            c.name.clone(),
                            c.http_only,
                            c.secure,
                            c.same_site.to_ascii_lowercase(),
                        ));
                    }
                }
                Err(e) => src.failed("auth-sim", &e),
            }
        }
        cookies.sort();
        cookies.dedup_by(|a, b| a.0 == b.0);
        let https = ctx.snapshot().await.map(|s| s.https).unwrap_or(false);
        for (name, http_only, secure, same_site) in
            cookies.iter().filter(|c| is_session_cookie(&c.0))
        {
            let mut missing = Vec::new();
            if !http_only {
                missing.push("HttpOnly");
            }
            if https && !secure {
                missing.push("Secure");
            }
            if same_site.is_empty() || same_site == "none" {
                missing.push("SameSite=Lax/Strict");
            }
            if missing.is_empty() {
                continue;
            }
            let sev = if !http_only {
                Severity::High
            } else {
                Severity::Medium
            };
            r.findings.push(
                FindingDraft::fail(key, sev, format!("Session cookie `{name}` is missing {}", missing.join(", ")))
                    .impact("Without HttpOnly any injected script can steal the session; without Secure/SameSite the cookie leaks over plain HTTP or to cross-site requests.")
                    .fix("Set session cookies with HttpOnly; Secure; SameSite=Lax (or Strict) on the server.")
                    .proof(json!({ "source": "live-cookies", "cookie": name, "http_only": http_only, "secure": secure, "same_site": same_site })),
            );
        }
        ctx.log(key, format!("live: inspected {} cookie(s)", cookies.len()))
            .await;
    }
    src.finish(r, "no repository or live URL to inspect")
}

pub async fn xss(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::XssProtection;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    add_rules(ctx, key, &mut r, &mut src).await;
    if ctx.has_url() {
        if let Some(snap) = ctx.snapshot().await {
            src.ran("live-headers");
            if let Some(csp) = snap.root.header("content-security-policy") {
                let script_src = csp
                    .split(';')
                    .map(str::trim)
                    .find(|d| d.starts_with("script-src"))
                    .or_else(|| {
                        csp.split(';')
                            .map(str::trim)
                            .find(|d| d.starts_with("default-src"))
                    })
                    .unwrap_or("");
                let weak: Vec<&str> = ["'unsafe-inline'", "'unsafe-eval'", "*", "data:"]
                    .into_iter()
                    .filter(|w| script_src.split_whitespace().any(|t| t == *w))
                    .collect();
                if !weak.is_empty()
                    && !script_src.contains("'nonce-")
                    && !script_src.contains("'strict-dynamic'")
                {
                    r.findings.push(
                        FindingDraft::fail(key, Severity::Medium, format!("Content-Security-Policy allows {}", weak.join(", ")))
                            .impact("A CSP that allows inline or eval'd script does not stop injected scripts, so one XSS bug becomes account takeover.")
                            .fix("Use a nonce-based script-src ('nonce-…' 'strict-dynamic') and remove 'unsafe-inline' / 'unsafe-eval'.")
                            .proof(json!({ "source": "live-headers", "script_src": script_src })),
                    );
                }
            }
        }
    }
    src.finish(r, "no repository or live URL to inspect")
}

pub async fn api_endpoints(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::ApiEndpoints;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    add_rules(ctx, key, &mut r, &mut src).await;
    if ctx.has_url() {
        if let Ok(Some(live)) = ctx.live().await {
            src.ran("live-graphql");
            let q = r#"{"query":"query ShipGateIntrospection { __schema { queryType { name } types { name } } }"}"#;
            for path in ["/graphql", "/api/graphql"] {
                let Some(resp) = live
                    .request(Method::POST, path, &[], Some(q.to_string()))
                    .await
                else {
                    continue;
                };
                if resp.status.is_success() && resp.body.contains("\"__schema\"") {
                    let types = resp.body.matches("\"name\"").count();
                    ctx.log(key, format!("live: GraphQL introspection open at {path}"))
                        .await;
                    r.findings.push(
                        FindingDraft::fail(key, Severity::Medium, format!("GraphQL introspection is enabled at {path}"))
                            .impact("Attackers can download your whole API schema, including hidden admin mutations, and target them directly.")
                            .fix("Disable introspection in production (introspection: process.env.NODE_ENV !== 'production') and add depth/cost limits.")
                            .proof(json!({ "source": "live-graphql", "path": path, "status": resp.status.as_u16(), "schema_names_returned": types })),
                    );
                    break;
                }
            }
        }
    }
    src.finish(r, "no repository or live URL to inspect")
}
