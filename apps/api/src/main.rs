use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use shipgate_api::config::Config;
use shipgate_api::crypto::EnvelopeCipher;
use shipgate_api::middleware::rate_limit::RateLimiter;
use shipgate_api::state::AppState;
use shipgate_api::tokens::Keys;
use shipgate_api::{app, db, password};
use tokio::sync::Semaphore;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_current_span(false)
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info,sqlx=warn")),
        )
        .init();

    if let Err(e) = run().await {
        tracing::error!(error = %e, "fatal startup error");
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}

async fn run() -> anyhow::Result<()> {
    // Fail fast: refuse to start with missing or weak configuration.
    let cfg = Config::from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    tracing::info!(env = ?cfg.app_env, github_oauth = cfg.github_oauth.is_some(), "configuration loaded");

    let pool = db::connect(cfg.database_url.expose(), cfg.database_max_connections).await?;
    db::assert_least_privilege(&pool).await?;

    let redis_client = redis::Client::open(cfg.redis_url.expose())?;
    let redis = redis::aio::ConnectionManager::new(redis_client).await?;

    let keys = Keys::new(cfg.jwt_signing_secret.expose());
    let cipher = EnvelopeCipher::new(&cfg.encryption_master_key)?;
    tokio::task::spawn_blocking(password::warm_up).await?;

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("ShipGate/0.1")
        .build()?;

    let addr = SocketAddr::new(cfg.api_host, cfg.api_port);
    let state = AppState {
        cfg: Arc::new(cfg),
        db: pool.clone(),
        limiter: RateLimiter::new(redis.clone()),
        redis,
        keys: Arc::new(keys),
        cipher: Arc::new(cipher),
        http,
        hash_permits: Arc::new(Semaphore::new(4)),
        started_at: Instant::now(),
    };

    let router = app::build_router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "shipgate-api listening");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    pool.close().await;
    tracing::info!("shutdown complete");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutdown signal received");
}
