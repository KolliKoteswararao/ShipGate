use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use shipgate_api::certificate::CertSigner;
use shipgate_api::config::Config;
use shipgate_api::crypto::EnvelopeCipher;
use shipgate_api::engine::autofix::Claude;
use shipgate_api::engine::fixjobs::{self, FixSettings};
use shipgate_api::engine::queue::{self, WorkerDeps};
use shipgate_api::github::GitHub;
use shipgate_api::middleware::rate_limit::RateLimiter;
use shipgate_api::state::AppState;
use shipgate_api::tokens::Keys;
use shipgate_api::{app, db, password};
use tokio::sync::Semaphore;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    // `shipgate-api healthcheck`: the container health probe (the distroless
    // image has no shell or curl). Exit 0 only if /healthz answers 200.
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        std::process::exit(if healthcheck().await { 0 } else { 1 });
    }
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

/// Process roles. The public API never needs the Docker socket; only the
/// worker role launches sandboxes, so it can run as a separate private service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Api,
    Worker,
    All,
}

fn mode() -> anyhow::Result<Mode> {
    match std::env::var("SHIPGATE_MODE").as_deref().unwrap_or("api") {
        "api" => Ok(Mode::Api),
        "worker" => Ok(Mode::Worker),
        "all" => Ok(Mode::All),
        other => anyhow::bail!("SHIPGATE_MODE must be api, worker or all (got {other:?})"),
    }
}

/// A short, docker/redis-safe identifier for this process instance.
fn instance_id() -> String {
    let host: String = std::env::var("HOSTNAME")
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(48)
        .collect();
    if host.is_empty() {
        "local".to_string()
    } else {
        host
    }
}

async fn healthcheck() -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let port: u16 = std::env::var("API_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);
    let probe = async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        s.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await?;
        Ok::<bool, std::io::Error>(
            buf[..n].starts_with(b"HTTP/1.0 200") || buf[..n].starts_with(b"HTTP/1.1 200"),
        )
    };
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(3), probe).await,
        Ok(Ok(true))
    )
}

async fn run() -> anyhow::Result<()> {
    // Fail fast: refuse to start with missing or weak configuration.
    let cfg = Config::from_env().map_err(|e| anyhow::anyhow!("{e}"))?;
    let mode = mode()?;
    tracing::info!(env = ?cfg.app_env, ?mode, github_oauth = cfg.github_oauth.is_some(), "configuration loaded");
    if let Some(path) = &cfg.sandbox.dev_ca_file {
        let pem = std::fs::read(path)
            .map_err(|e| anyhow::anyhow!("SCAN_DEV_CA_FILE: cannot read {path}: {e}"))?;
        let n = shipgate_api::middleware::ssrf_guard::install_dev_roots(&pem)
            .map_err(|e| anyhow::anyhow!("SCAN_DEV_CA_FILE: {e}"))?;
        tracing::warn!(
            certificates = n,
            "development CA trusted for live scans (never in production)"
        );
    }

    // One-shot maintenance command: refresh the offline vulnerability DBs.
    if std::env::args().nth(1).as_deref() == Some("refresh-vulndb") {
        return queue::refresh_vulndb(&cfg.sandbox).await;
    }

    let pool = db::connect(cfg.database_url.expose(), cfg.database_max_connections).await?;
    db::assert_least_privilege(&pool).await?;

    let redis_client = redis::Client::open(cfg.redis_url.expose())?;
    let redis = redis::aio::ConnectionManager::new(redis_client.clone()).await?;

    let keys = Keys::new(cfg.jwt_signing_secret.expose());
    let cipher = EnvelopeCipher::new(&cfg.encryption_master_key)?
        .with_previous(&cfg.encryption_master_key_previous)?;
    tokio::task::spawn_blocking(password::warm_up).await?;

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("ShipGate/0.1")
        .build()?;

    let addr = SocketAddr::new(cfg.api_host, cfg.api_port);
    let github = Arc::new(GitHub::new(cfg.github_app.clone())?);
    let signer = Arc::new(
        CertSigner::from_master_key(&cfg.encryption_master_key)
            .with_previous(&cfg.encryption_master_key_previous),
    );
    let billing = Arc::new(shipgate_api::billing::Billing::from_config(&cfg)?);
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
        github: github.clone(),
        signer,
        billing,
    };

    if mode != Mode::Api {
        // Registry lookups (slopsquatting guard) go only to fixed public
        // registries; never used with customer-supplied URLs.
        let registry_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(3))
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(15))
            .user_agent("ShipGate-Registry-Verifier/0.1 (+https://shipgate.dev)")
            .build()?;
        // Say loudly, once, if scans will not be able to start any sandbox.
        match shipgate_api::engine::docker_sandbox::self_check(&state.cfg.sandbox).await {
            Ok(()) => tracing::info!("docker reachable; scan sandboxes can start"),
            Err(msg) => tracing::error!(
                docker_error = %msg,
                "docker is NOT reachable from the worker; every repo and live-probe scan will be skipped until this is fixed"
            ),
        }
        let deps = WorkerDeps {
            db: state.db.clone(),
            redis: state.redis.clone(),
            redis_client,
            cipher: state.cipher.clone(),
            sandbox: Arc::new(state.cfg.sandbox.clone()),
            http: registry_http,
            instance: instance_id(),
            github,
            fixes: Arc::new(FixSettings {
                server_ai_key: state.cfg.anthropic_api_key.clone(),
                model: state.cfg.autofix_model.clone(),
                frontend_url: state.cfg.frontend_url.clone(),
                claude: Claude::new()?,
            }),
        };
        queue::spawn_workers(deps.clone()).await?;
        shipgate_api::engine::cigate::spawn(deps.clone(), state.cfg.frontend_url.clone()).await?;
        fixjobs::spawn(deps, 1).await?;
    }
    if mode == Mode::Worker {
        tracing::info!("worker mode: no HTTP listener");
        shutdown_signal().await;
        // Finish running scans/fixes before exiting (compose gives the worker
        // a matching stop_grace_period); queued jobs wait for the next process.
        // Just under the worker's stop_grace_period (10 min) in compose.
        let max = std::time::Duration::from_secs(540);
        tracing::info!(
            running = shipgate_api::engine::lifecycle::in_flight(),
            "draining: no new jobs will start"
        );
        let left = shipgate_api::engine::lifecycle::drain(max).await;
        if left > 0 {
            tracing::warn!(
                left,
                "drain timed out; interrupted jobs are re-queued by the next worker"
            );
        }
        pool.close().await;
        return Ok(());
    }

    let linger = std::time::Duration::from_secs(state.cfg.shutdown_linger_secs);
    let router = app::build_router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "shipgate-api listening");
    // On SIGTERM the listener closes at once and requests already running
    // finish. The process then stays up for `linger` with its port closed:
    // nginx gets an instant refusal, retries on another replica and marks
    // this one down (fail_timeout=30s in infra/nginx/default.conf). That mark
    // outlasts the exit plus nginx's next DNS refresh (every 10 s), so nginx
    // never sends a request to the vanished address and waits on it.
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    if !linger.is_zero() {
        tracing::info!(secs = linger.as_secs(), "requests finished; lingering");
        tokio::time::sleep(linger).await;
    }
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
