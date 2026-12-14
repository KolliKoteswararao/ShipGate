//! Live-surface checks: 8 rate limiting, 10 CORS, 11 security headers,
//! 12 debug mode and 15 exposed files (each also reads source rules/inventory
//! when a repository is attached).

use reqwest::{Method, StatusCode};
use serde_json::json;

use super::{add_rules, ScanCtx, Sources};
use crate::engine::live::{looks_like_stack_trace, HOSTILE_ORIGIN};
use crate::engine::types::{CheckKey, CheckResult, FindingDraft, Severity};

const BURST: usize = 15;

pub async fn rate_limiting(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::RateLimiting;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    // The dependency heuristic only guesses. A live burst that gets a 429 is
    // proof that a limiter exists (hand-written or not), so it overrides it.
    let mut no_library_warn = None;

    if ctx.has_repo() {
        if let Ok(ws) = ctx.workspace().await {
            src.ran("inventory");
            if ws.inventory.rate_limit_libraries.is_empty() && !ws.inventory.manifests.is_empty() {
                no_library_warn = Some(
                    FindingDraft::warn(key, Severity::Medium, "No rate-limiting library found in dependencies")
                        .impact("Without rate limits, bots can brute-force passwords, scrape data or run up your AI/API bill.")
                        .fix("Add a limiter (express-rate-limit, @upstash/ratelimit, rate-limiter-flexible, slowapi…) on login, signup and expensive endpoints.")
                        .proof(json!({ "source": "inventory", "manifests": ws.inventory.manifests.iter().map(|m| m.path.clone()).collect::<Vec<_>>() })),
                );
            }
        }
    }

    if ctx.has_url() {
        if let Ok(Some(live)) = ctx.live().await {
            // Target the login endpoint when known: that is where limits matter.
            let mut path = ctx.auth.as_ref().and_then(|a| a.login_path.clone());
            if path.is_none() {
                for p in ["/api/auth/login", "/api/login", "/login", "/auth/login"] {
                    if let Some(resp) = live.get(p).await {
                        if resp.status != StatusCode::NOT_FOUND
                            && resp.status != StatusCode::METHOD_NOT_ALLOWED
                        {
                            path = Some(p.to_string());
                            break;
                        }
                    }
                }
            }
            let path = path.unwrap_or_else(|| live.base().path().to_string());
            src.ran("live-burst");
            // Fired all at once, like a brute-force tool: one request after the
            // other is paced by the server's own response time, so a slow page
            // could stay under a per-second limit that a real attack exceeds.
            let responses =
                futures_util::future::join_all((0..BURST).map(|_| live.get(&path))).await;
            let mut statuses = Vec::with_capacity(BURST);
            let mut limit_headers = false;
            for resp in responses.into_iter().flatten() {
                statuses.push(resp.status.as_u16());
                limit_headers |= [
                    "ratelimit-limit",
                    "x-ratelimit-limit",
                    "ratelimit-policy",
                    "retry-after",
                ]
                .iter()
                .any(|h| resp.headers.contains_key(*h));
            }
            let limited = statuses
                .iter()
                .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS.as_u16())
                .count();
            let limited_at = (limited > 0).then_some(limited);
            ctx.log(
                key,
                format!(
                    "live: {} concurrent GET {path}, {limited} answered 429",
                    statuses.len()
                ),
            )
            .await;
            if limited_at.is_some() && no_library_warn.take().is_some() {
                ctx.log(
                    key,
                    "live burst was rate limited, so the missing-library warning does not apply",
                )
                .await;
            }
            if limited_at.is_none() && statuses.len() == BURST {
                let sev = if path.contains("login") {
                    Severity::High
                } else {
                    Severity::Medium
                };
                r.findings.push(
                    FindingDraft::fail(key, sev, format!("{BURST} rapid requests to {path} were never rate limited"))
                        .impact("Attackers can try thousands of passwords per minute or hammer this endpoint until your bill or database falls over.")
                        .fix("Return 429 with Retry-After after a small number of attempts per IP/account (e.g. 5 logins per 15 minutes) using a shared store like Redis.")
                        .proof(json!({ "source": "live-burst", "path": path, "requests": BURST, "statuses": statuses, "rate_limit_headers_seen": limit_headers })),
                );
            }
        }
    }
    r.findings.extend(no_library_warn);
    src.finish(r, "no repository or live URL to inspect")
}

pub async fn cors(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::CorsSettings;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    add_rules(ctx, key, &mut r, &mut src).await;
    if ctx.has_url() {
        if let Ok(Some(live)) = ctx.live().await {
            src.ran("live-cors");
            let path = live.base().path().to_string();
            let pre = live
                .request(
                    Method::OPTIONS,
                    &path,
                    &[
                        ("origin", HOSTILE_ORIGIN),
                        ("access-control-request-method", "GET"),
                    ],
                    None,
                )
                .await;
            let get = live
                .request(Method::GET, &path, &[("origin", HOSTILE_ORIGIN)], None)
                .await;
            let mut worst: Option<(Severity, &str, String, bool)> = None;
            for (kind, resp) in [("preflight", pre), ("simple GET", get)] {
                let Some(resp) = resp else { continue };
                let acao = resp
                    .header("access-control-allow-origin")
                    .unwrap_or_default();
                let creds = resp
                    .header("access-control-allow-credentials")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let sev = if acao == HOSTILE_ORIGIN && creds {
                    Some(Severity::Critical)
                } else if acao == HOSTILE_ORIGIN || acao == "null" || (acao == "*" && creds) {
                    Some(Severity::High)
                } else if acao == "*" {
                    Some(Severity::Low)
                } else {
                    None
                };
                if let Some(s) = sev {
                    if worst.as_ref().is_none_or(|w| s > w.0) {
                        worst = Some((s, kind, acao, creds));
                    }
                }
            }
            ctx.log(
                key,
                format!("live: hostile-origin CORS probe from {HOSTILE_ORIGIN}"),
            )
            .await;
            if let Some((sev, kind, acao, creds)) = worst {
                let title = if acao == HOSTILE_ORIGIN {
                    if creds {
                        "CORS reflects any origin with credentials allowed"
                    } else {
                        "CORS reflects any origin"
                    }
                } else if acao == "*" {
                    "CORS allows every origin (*)"
                } else {
                    "CORS allows the null origin"
                };
                r.findings.push(
                    FindingDraft::fail(key, sev, title)
                        .impact("Any website your users visit can call your API in their name and read the responses, including private data.")
                        .fix("Answer CORS only for an explicit allowlist of your own origins, and never combine a reflected or * origin with Access-Control-Allow-Credentials: true.")
                        .proof(json!({ "source": "live-cors", "probe": kind, "origin_sent": HOSTILE_ORIGIN, "access_control_allow_origin": acao, "allow_credentials": creds })),
                );
            }
        }
    }
    src.finish(r, "no repository or live URL to inspect")
}

pub async fn security_headers(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::SecurityHeaders;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    add_rules(ctx, key, &mut r, &mut src).await;
    if ctx.has_url() {
        if let Some(snap) = ctx.snapshot().await {
            src.ran("live-headers");
            let h = &snap.root;
            let mut missing: Vec<(&str, Severity, &str)> = Vec::new();
            if !snap.https {
                r.findings.push(
                    FindingDraft::fail(key, Severity::High, "Site is served over plain HTTP")
                        .impact("Passwords, cookies and data travel unencrypted and can be read or changed on any shared network.")
                        .fix("Serve only over HTTPS and redirect HTTP to HTTPS; then add Strict-Transport-Security.")
                        .proof(json!({ "source": "live-headers", "scheme": "http" })),
                );
            } else if h.header("strict-transport-security").is_none() {
                missing.push((
                    "Strict-Transport-Security",
                    Severity::Medium,
                    "max-age=63072000; includeSubDomains; preload",
                ));
            }
            if h.header("content-security-policy").is_none() {
                missing.push((
                    "Content-Security-Policy",
                    Severity::Medium,
                    "default-src 'self'; script-src 'self' 'nonce-…'; frame-ancestors 'none'",
                ));
            }
            let csp_frames = h
                .header("content-security-policy")
                .is_some_and(|c| c.contains("frame-ancestors"));
            if h.header("x-frame-options").is_none() && !csp_frames {
                missing.push((
                    "X-Frame-Options",
                    Severity::Medium,
                    "DENY (or CSP frame-ancestors 'none')",
                ));
            }
            if h.header("x-content-type-options").is_none() {
                missing.push(("X-Content-Type-Options", Severity::Low, "nosniff"));
            }
            if h.header("referrer-policy").is_none() {
                missing.push((
                    "Referrer-Policy",
                    Severity::Low,
                    "strict-origin-when-cross-origin",
                ));
            }
            if h.header("permissions-policy").is_none() {
                missing.push((
                    "Permissions-Policy",
                    Severity::Low,
                    "camera=(), microphone=(), geolocation=()",
                ));
            }
            for (name, sev, value) in &missing {
                r.findings.push(
                    FindingDraft::fail(key, *sev, format!("Missing {name} header"))
                        .impact(match *name {
                            "Content-Security-Policy" => "Without a CSP, any injected script runs with full access to your users' sessions.",
                            "X-Frame-Options" => "Your pages can be framed by other sites to trick users into clicking (clickjacking).",
                            "Strict-Transport-Security" => "Browsers may still connect over plain HTTP first, which can be intercepted.",
                            _ => "Browsers fall back to permissive defaults that leak data or enable content-type confusion.",
                        })
                        .fix(format!("Send `{name}: {value}` on every response."))
                        .proof(json!({ "source": "live-headers", "header": name, "present": false, "status": h.status.as_u16() })),
                );
            }
            for leak in ["x-powered-by", "server"] {
                if let Some(v) = h.header(leak) {
                    if leak == "x-powered-by" || v.chars().any(|c| c.is_ascii_digit()) {
                        r.findings.push(
                            FindingDraft::fail(key, Severity::Low, format!("{} header reveals the stack ({v})", if leak == "server" { "Server" } else { "X-Powered-By" }))
                                .impact("Version banners tell attackers exactly which exploits to try.")
                                .fix("Remove X-Powered-By (app.disable('x-powered-by')) and strip versions from Server.")
                                .proof(json!({ "source": "live-headers", "header": leak, "value": v.chars().take(60).collect::<String>() })),
                        );
                    }
                }
            }
            ctx.log(
                key,
                format!("live: {} recommended header(s) missing", missing.len()),
            )
            .await;
        } else {
            src.failed("live", "target did not respond");
        }
    }
    src.finish(r, "no repository or live URL to inspect")
}

pub async fn debug_mode(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::DebugMode;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    add_rules(ctx, key, &mut r, &mut src).await;
    if ctx.has_url() {
        if let (Ok(Some(live)), Some(snap)) = (ctx.live().await, ctx.snapshot().await) {
            src.ran("live-debug");
            for s in snap
                .scripts
                .iter()
                .filter(|s| s.source_map_exposed.is_some())
            {
                let map = s.source_map_exposed.clone().unwrap_or_default();
                r.findings.push(
                    FindingDraft::fail(key, Severity::Medium, format!("Production source map exposed: {map}"))
                        .impact("Source maps hand anyone your original, readable source code, including comments, internal routes and logic.")
                        .fix("Disable production browser source maps (productionBrowserSourceMaps: false / build.sourcemap: false) or upload them privately to your error tracker.")
                        .proof(json!({ "source": "live-debug", "script": s.path, "source_map": map, "status": 200 })),
                );
            }
            // Malformed-input probes that a production app should answer with
            // a generic error page, never a stack trace.
            let probes = [
                "/api/__shipgate_probe__/%27%22",
                "/__shipgate_probe__%ff",
                "/?__shipgate_probe[]=%00",
            ];
            for p in probes {
                let Some(resp) = live.get(p).await else {
                    continue;
                };
                if let Some(kind) = looks_like_stack_trace(&resp.body) {
                    r.findings.push(
                        FindingDraft::fail(key, Severity::High, format!("{kind} returned to visitors"))
                            .impact("Error pages leak file paths, library versions and code, which maps out your app for attackers.")
                            .fix("Disable debug mode in production, log errors server-side, and return a generic error message with a request id.")
                            .proof(json!({ "source": "live-debug", "probe": p, "status": resp.status.as_u16(), "signature": kind })),
                    );
                    break;
                }
            }
            ctx.log(
                key,
                format!(
                    "live: checked {} script(s) for source maps and sent {} error probes",
                    snap.scripts.len(),
                    probes.len()
                ),
            )
            .await;
        }
    }
    src.finish(r, "no repository or live URL to inspect")
}

pub async fn exposed_files(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::ExposedFiles;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    if ctx.has_url() {
        match ctx.nuclei().await {
            Ok(hits) => {
                src.ran("nuclei");
                let mine: Vec<_> = hits.iter().filter(|h| h.check == key.key()).collect();
                ctx.log(
                    key,
                    format!("nuclei: {} exposed sensitive file(s)", mine.len()),
                )
                .await;
                for h in mine {
                    let what = if h.matched_path.contains(".git") {
                        "Git repository metadata"
                    } else if h.matched_path.contains(".env") {
                        "Environment file"
                    } else {
                        "Sensitive file"
                    };
                    r.findings.push(
                        FindingDraft::fail(key, Severity::Critical, format!("{what} publicly downloadable at {}", h.matched_path))
                            .impact("Anyone can download this file. Env files contain live credentials; an exposed .git folder lets attackers rebuild your entire source code and history.")
                            .fix("Block dotfiles and backups at the web server/CDN, serve only your build output directory, and rotate anything the file contained.")
                            .proof(json!({ "source": "nuclei", "template": h.template_id, "path": h.matched_path, "matcher": h.matcher, "response": "200 with file-specific content (body not stored)" })),
                    );
                }
            }
            Err(e) => src.failed("nuclei", &e),
        }
    }
    src.finish(r, "exposed-file probing needs a live URL")
}
