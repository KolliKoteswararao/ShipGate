use std::sync::Arc;
use std::time::Instant;

use redis::aio::ConnectionManager;
use sqlx::PgPool;
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::crypto::EnvelopeCipher;
use crate::middleware::rate_limit::RateLimiter;
use crate::tokens::Keys;

/// Shared, cheaply clonable application state.
#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub db: PgPool,
    /// Multiplexed, auto-reconnecting Redis/Valkey connection (clone = share).
    pub redis: ConnectionManager,
    pub limiter: RateLimiter,
    pub keys: Arc<Keys>,
    pub cipher: Arc<EnvelopeCipher>,
    /// Client for fixed first-party upstreams (GitHub). Never used with
    /// user-supplied URLs — those go through `ssrf_guard::pinned_client`.
    pub http: reqwest::Client,
    /// Bounds concurrent Argon2id work (64 MiB each) to cap memory.
    pub hash_permits: Arc<Semaphore>,
    pub started_at: Instant,
    /// GitHub App client (repository linking only; PRs are opened by the worker).
    pub github: Arc<crate::github::GitHub>,
    /// Ed25519 signer for Pre-Flight certificates.
    pub signer: Arc<crate::certificate::CertSigner>,
    /// Stripe and Razorpay clients (each `None` when not configured).
    pub billing: Arc<crate::billing::Billing>,
}
