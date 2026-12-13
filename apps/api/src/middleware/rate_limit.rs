//! Redis/Valkey sliding-window rate limiter.
//!
//! A sorted set per (policy, subject) stores one member per accepted request,
//! scored by the Redis server clock in milliseconds. The Lua script trims
//! entries older than the window, counts, and admits atomically — consistent
//! across any number of API replicas. If Redis is unreachable the limiter
//! fails CLOSED (503) rather than silently disabling protection.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use redis::aio::ConnectionManager;
use redis::Script;
use std::sync::Arc;

use crate::error::AppError;
use crate::middleware::{auth::ACCESS_COOKIE, client_ip_from};
use crate::state::AppState;

const SCRIPT: &str = r#"
local key    = KEYS[1]
local window = tonumber(ARGV[1])
local limit  = tonumber(ARGV[2])
local t      = redis.call('TIME')
local now    = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count < limit then
  redis.call('ZADD', key, now, now .. '-' .. t[2] .. '-' .. ARGV[3])
  redis.call('PEXPIRE', key, window)
  return {1, limit - count - 1, 0}
end
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local retry = window
if oldest[2] then retry = tonumber(oldest[2]) + window - now end
return {0, 0, retry}
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyBy {
    /// Client IP address.
    Ip,
    /// Authenticated user id (from a valid access token), falling back to IP.
    UserOrIp,
}

#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub name: &'static str,
    pub limit: u32,
    pub window_secs: u64,
    pub key_by: KeyBy,
}

/// Policies mandated by the dogfooding checklist.
pub mod policies {
    use super::{KeyBy, Policy};
    pub const GUEST_SCAN: Policy = Policy {
        name: "guest_scan",
        limit: 3,
        window_secs: 3600,
        key_by: KeyBy::Ip,
    };
    pub const LOGIN: Policy = Policy {
        name: "login",
        limit: 5,
        window_secs: 900,
        key_by: KeyBy::Ip,
    };
    pub const REGISTER: Policy = Policy {
        name: "register",
        limit: 5,
        window_secs: 900,
        key_by: KeyBy::Ip,
    };
    pub const REFRESH: Policy = Policy {
        name: "refresh",
        limit: 30,
        window_secs: 900,
        key_by: KeyBy::Ip,
    };
    pub const OAUTH: Policy = Policy {
        name: "oauth",
        limit: 20,
        window_secs: 900,
        key_by: KeyBy::Ip,
    };
    pub const MUTATION: Policy = Policy {
        name: "mutation",
        limit: 60,
        window_secs: 60,
        key_by: KeyBy::UserOrIp,
    };
    /// Authenticated scan creation and re-verification (each spawns sandboxes).
    pub const SCAN_CREATE: Policy = Policy {
        name: "scan_create",
        limit: 20,
        window_secs: 3600,
        key_by: KeyBy::UserOrIp,
    };
    /// Reading scan results.
    pub const SCAN_READ: Policy = Policy {
        name: "scan_read",
        limit: 120,
        window_secs: 60,
        key_by: KeyBy::UserOrIp,
    };
    /// Dashboard and project reads.
    pub const DASHBOARD_READ: Policy = Policy {
        name: "dashboard_read",
        limit: 120,
        window_secs: 60,
        key_by: KeyBy::UserOrIp,
    };
    /// Public badge images (cached for 5 minutes downstream).
    pub const BADGE: Policy = Policy {
        name: "badge",
        limit: 300,
        window_secs: 60,
        key_by: KeyBy::Ip,
    };
    /// AI fix generation (each call spends model tokens and a sandbox run).
    pub const AUTOFIX: Policy = Policy {
        name: "autofix",
        limit: 20,
        window_secs: 3600,
        key_by: KeyBy::UserOrIp,
    };
    /// Opening GitHub fix pull requests.
    pub const FIX_PR: Policy = Policy {
        name: "fix_pr",
        limit: 30,
        window_secs: 3600,
        key_by: KeyBy::UserOrIp,
    };
    /// Issuing/downloading certificate PDFs (signing + optional logo fetch).
    pub const CERTIFICATE: Policy = Policy {
        name: "certificate",
        limit: 30,
        window_secs: 600,
        key_by: KeyBy::UserOrIp,
    };
    /// Public certificate verification lookups.
    pub const CERT_VERIFY: Policy = Policy {
        name: "cert_verify",
        limit: 60,
        window_secs: 60,
        key_by: KeyBy::Ip,
    };
    /// Changing org AI keys, branding and GitHub links (sensitive settings).
    pub const SETTINGS: Policy = Policy {
        name: "settings",
        limit: 20,
        window_secs: 600,
        key_by: KeyBy::UserOrIp,
    };
    /// Starting a checkout session (each call creates a provider object).
    pub const BILLING: Policy = Policy {
        name: "billing",
        limit: 10,
        window_secs: 600,
        key_by: KeyBy::UserOrIp,
    };
    /// Signed provider webhooks (Stripe, Razorpay, GitHub). Keyed by sender IP;
    /// high enough for retry storms, low enough to cap unsigned floods.
    pub const WEBHOOK: Policy = Policy {
        name: "webhook",
        limit: 600,
        window_secs: 60,
        key_by: KeyBy::Ip,
    };
    /// Opening SSE streams (each holds a connection for up to 20 minutes).
    pub const SCAN_STREAM: Policy = Policy {
        name: "scan_stream",
        limit: 30,
        window_secs: 300,
        key_by: KeyBy::UserOrIp,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub remaining: u32,
    pub retry_after_ms: u64,
}

#[derive(Clone)]
pub struct RateLimiter {
    conn: ConnectionManager,
    script: Arc<Script>,
}

impl RateLimiter {
    pub fn new(conn: ConnectionManager) -> Self {
        Self {
            conn,
            script: Arc::new(Script::new(SCRIPT)),
        }
    }

    pub async fn check(
        &self,
        policy: &Policy,
        subject: &str,
    ) -> Result<Decision, redis::RedisError> {
        let key = format!("sg:rl:{}:{}", policy.name, subject);
        let nonce = crate::crypto::hex(&crate::crypto::random_bytes::<6>());
        let mut conn = self.conn.clone();
        let (allowed, remaining, retry): (i64, i64, i64) = self
            .script
            .key(key)
            .arg(policy.window_secs * 1000)
            .arg(policy.limit)
            .arg(nonce)
            .invoke_async(&mut conn)
            .await?;
        Ok(Decision {
            allowed: allowed == 1,
            remaining: remaining.max(0) as u32,
            retry_after_ms: retry.max(0) as u64,
        })
    }
}

fn subject_for(state: &AppState, req: &Request, policy: &Policy) -> String {
    if policy.key_by == KeyBy::UserOrIp {
        let jar = CookieJar::from_headers(req.headers());
        if let Some(claims) = jar
            .get(ACCESS_COOKIE)
            .and_then(|c| state.keys.verify_access(c.value()))
        {
            return format!("u:{}", claims.sub);
        }
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    match client_ip_from(req.headers(), peer, state.cfg.trust_proxy_headers) {
        Some(ip) => format!("ip:{}", state.keys.hash_ip(&ip.to_string())),
        None => "ip:unknown".to_string(),
    }
}

/// `axum::middleware::from_fn_with_state((state, POLICY), enforce)`
pub async fn enforce(
    State((state, policy)): State<(AppState, Policy)>,
    req: Request,
    next: Next,
) -> Response {
    let subject = subject_for(&state, &req, &policy);
    match state.limiter.check(&policy, &subject).await {
        Ok(d) if d.allowed => {
            let mut resp = next.run(req).await;
            let h = resp.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&policy.limit.to_string()) {
                h.insert(HeaderName::from_static("ratelimit-limit"), v);
            }
            if let Ok(v) = HeaderValue::from_str(&d.remaining.to_string()) {
                h.insert(HeaderName::from_static("ratelimit-remaining"), v);
            }
            resp
        }
        Ok(d) => {
            tracing::info!(policy = policy.name, "rate limit exceeded");
            AppError::RateLimited {
                retry_after_secs: d.retry_after_ms.div_ceil(1000),
            }
            .into_response()
        }
        Err(e) => {
            tracing::error!(policy = policy.name, error = %e, "rate limiter unavailable; failing closed");
            AppError::ServiceUnavailable.into_response()
        }
    }
}
