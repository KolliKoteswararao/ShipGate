//! Durable scan queue on Redis/Valkey and the background workers.
//!
//! * `enqueue` LPUSHes a job onto `sg:queue:scans`.
//! * Each worker BLMOVEs a job into its instance's processing list, runs it,
//!   then LREMs it. On startup an instance moves anything left in its own
//!   processing list back to the queue (crash recovery).
//! * Blocking commands use a dedicated connection per worker, never the shared
//!   multiplexed `ConnectionManager` (a blocked BLMOVE would stall every other
//!   command on it).
//! * Staging test credentials travel sealed with AES-256-GCM (AAD = scan id),
//!   so they are never readable in Redis and are never written to Postgres.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use super::docker_sandbox::{self, Net, RunSpec};
use super::orchestrator::{self, AuthSimConfig, ScanCtx, ScanError, ScanParams};
use super::types::CheckKey;
use crate::config::SandboxConfig;
use crate::crypto::EnvelopeCipher;
use crate::db::queries::scans as q;
use crate::db::{with_tenant_tx, TenantCtx};

pub const QUEUE_KEY: &str = "sg:queue:scans";
const JOB_MAX_AGE_SECS: i64 = 6 * 3600;
const VULNDB_REFRESH_EVERY: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub scan_id: Uuid,
    /// Re-verify a single check instead of running the full scan.
    pub only: Option<String>,
    /// base64(nonce || ciphertext) of the AuthSimConfig JSON.
    pub sealed_auth: Option<String>,
    pub enqueued_at: i64,
    /// Set when crash recovery puts the job back: the scan row may already
    /// say "running" from the interrupted attempt, and must run again.
    #[serde(default)]
    pub recovered: bool,
}

fn processing_key(instance: &str) -> String {
    format!("sg:queue:processing:{instance}")
}

pub fn seal_auth(
    cipher: &EnvelopeCipher,
    scan_id: Uuid,
    auth: &AuthSimConfig,
) -> anyhow::Result<String> {
    let plain = serde_json::to_vec(auth)?;
    let sealed = cipher
        .encrypt(&plain, scan_id.as_bytes())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut out = sealed.nonce.to_vec();
    out.extend_from_slice(&sealed.ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

pub fn open_auth(cipher: &EnvelopeCipher, scan_id: Uuid, sealed: &str) -> Option<AuthSimConfig> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(sealed)
        .ok()?;
    if raw.len() <= 12 {
        return None;
    }
    let (nonce, ct) = raw.split_at(12);
    let plain = cipher.decrypt(ct, nonce, scan_id.as_bytes()).ok()?;
    serde_json::from_slice(&plain).ok()
}

pub async fn enqueue(redis: &mut ConnectionManager, job: &Job) -> redis::RedisResult<()> {
    let s = serde_json::to_string(job).map_err(|e| {
        redis::RedisError::from((
            redis::ErrorKind::TypeError,
            "job serialization",
            e.to_string(),
        ))
    })?;
    redis.lpush::<_, _, ()>(QUEUE_KEY, s).await
}

#[derive(Clone)]
pub struct WorkerDeps {
    pub db: PgPool,
    pub redis: ConnectionManager,
    pub redis_client: redis::Client,
    pub cipher: Arc<EnvelopeCipher>,
    pub sandbox: Arc<SandboxConfig>,
    /// Client for fixed first-party registries (slopsquatting guard).
    pub http: reqwest::Client,
    pub instance: String,
    /// GitHub App client (installation tokens for private repos and fix PRs).
    pub github: Arc<crate::github::GitHub>,
    pub fixes: super::fixjobs::SharedFixSettings,
}

/// Starts `scan_concurrency` workers plus the periodic vuln-DB refresher.
pub async fn spawn_workers(deps: WorkerDeps) -> anyhow::Result<()> {
    recover(&deps).await?;
    for n in 0..deps.sandbox.scan_concurrency {
        let d = deps.clone();
        tokio::spawn(async move { worker_loop(d, n).await });
    }
    let d = deps.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        loop {
            if let Err(e) = refresh_vulndb(&d.sandbox).await {
                tracing::warn!(error = %e, "vulnerability DB refresh failed; scans keep using the last good copy");
            }
            tokio::time::sleep(VULNDB_REFRESH_EVERY).await;
        }
    });
    tracing::info!(workers = deps.sandbox.scan_concurrency, instance = %deps.instance, "scan workers started");
    Ok(())
}

async fn recover(deps: &WorkerDeps) -> redis::RedisResult<()> {
    let mut c = deps.redis.clone();
    let key = processing_key(&deps.instance);
    let mut moved = 0;
    loop {
        let v: Option<String> = redis::cmd("RPOP").arg(&key).query_async(&mut c).await?;
        let Some(raw) = v else { break };
        // Mark it so the interrupted scan runs again instead of being skipped
        // as a duplicate; anything unparsable is put back untouched.
        let entry = match serde_json::from_str::<Job>(&raw) {
            Ok(mut job) => {
                job.recovered = true;
                serde_json::to_string(&job).unwrap_or(raw)
            }
            Err(_) => raw,
        };
        let _: i64 = c.rpush(QUEUE_KEY, entry).await?;
        moved += 1;
    }
    if moved > 0 {
        tracing::warn!(moved, "re-queued scans interrupted by a previous crash");
    }
    Ok(())
}

async fn worker_loop(deps: WorkerDeps, n: usize) {
    let pkey = processing_key(&deps.instance);
    loop {
        let mut conn = match deps.redis_client.get_multiplexed_async_connection().await {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(worker = n, error = %e, "queue connection failed; retrying");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        loop {
            if super::lifecycle::draining() {
                super::lifecycle::park().await;
            }
            let popped: redis::RedisResult<Option<String>> = redis::cmd("BLMOVE")
                .arg(QUEUE_KEY)
                .arg(&pkey)
                .arg("RIGHT")
                .arg("LEFT")
                .arg(5)
                .query_async(&mut conn)
                .await;
            let raw = match popped {
                Ok(Some(raw)) => raw,
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(worker = n, error = %e, "queue read failed; reconnecting");
                    break;
                }
            };
            let _running = super::lifecycle::InFlight::start();
            match serde_json::from_str::<Job>(&raw) {
                Ok(job) => process(&deps, job).await,
                Err(_) => tracing::error!(worker = n, "dropping malformed queue entry"),
            }
            let mut c = deps.redis.clone();
            let _: redis::RedisResult<i64> = c.lrem(&pkey, 1, &raw).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Runs one job end to end. Every failure path marks the scan failed; the
/// workspace volume is always destroyed.
pub async fn process(deps: &WorkerDeps, job: Job) {
    let scan_id = job.scan_id;
    if time::OffsetDateTime::now_utc().unix_timestamp() - job.enqueued_at > JOB_MAX_AGE_SECS {
        tracing::warn!(%scan_id, "dropping stale job");
        return;
    }
    // Pick the tenant context first; nothing else is read before it is set.
    let route = {
        let mut c = match deps.db.acquire().await {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(%scan_id, error = %e, "db unavailable");
                return;
            }
        };
        q::route(&mut c, scan_id).await
    };
    let tenant = match route {
        Ok(Some((None, _))) => TenantCtx::guest_scan(scan_id),
        Ok(Some((Some(org), Some(user)))) => TenantCtx::org(user, org),
        Ok(_) => {
            tracing::warn!(%scan_id, "job for unknown or ownerless scan dropped");
            return;
        }
        Err(e) => {
            tracing::error!(%scan_id, error = %e, "could not route scan");
            return;
        }
    };
    let scan = match with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { q::get(c, scan_id).await })
    })
    .await
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            tracing::warn!(%scan_id, "scan not visible in its tenant context");
            return;
        }
        Err(e) => {
            tracing::error!(%scan_id, error = %e, "could not load scan");
            return;
        }
    };
    let only = job.only.as_deref().and_then(CheckKey::parse);
    let rerun = job.recovered && scan.status == "running";
    if only.is_none() && scan.status != "queued" && !rerun {
        tracing::info!(%scan_id, status = %scan.status, "scan already processed; skipping duplicate job");
        return;
    }
    let auth = job
        .sealed_auth
        .as_deref()
        .and_then(|s| open_auth(&deps.cipher, scan_id, s));

    let access = repo_token_for(deps, tenant, &scan).await;
    let unpaid = matches!(access, Some(RepoAccess::Unpaid));
    let repo_token = match access {
        Some(RepoAccess::Token(t)) => Some(t),
        _ => None,
    };
    let ctx = Arc::new(ScanCtx::new(ScanParams {
        scan_id,
        tenant,
        db: deps.db.clone(),
        redis: deps.redis.clone(),
        http: deps.http.clone(),
        sandbox: deps.sandbox.clone(),
        repo: scan.target_repo.clone(),
        target_url: scan.target_url.clone(),
        auth,
        repo_token,
        checkout: None,
    }));
    tracing::info!(%scan_id, only = ?only.map(|k| k.key()), "scan started");
    let result = orchestrator::run(ctx.clone(), only).await;
    orchestrator::cleanup(&ctx).await;
    match result {
        Ok(card) => {
            tracing::info!(%scan_id, score = card.score, grade = card.grade, blocked = card.launch_blocked, "scan completed")
        }
        Err(ScanError::Fatal(code)) => {
            // An anonymous clone of a linked repo failing means it is private.
            let code = if unpaid && code == "repo_clone_failed" {
                "plan_required_private"
            } else {
                code
            };
            tracing::warn!(%scan_id, code, "scan failed");
            orchestrator::fail(&ctx, code).await;
        }
        Err(ScanError::Db(e)) => {
            tracing::error!(%scan_id, error = %e, "scan failed on database error");
            orchestrator::fail(&ctx, "internal_error").await;
        }
    }
}

/// An installation token when the scan's repository is its project's repo and
/// that project is linked to the GitHub App (needed for private repos).
/// Failure falls back to an anonymous clone, which works for public repos.
async fn repo_token_for(
    deps: &WorkerDeps,
    tenant: TenantCtx,
    scan: &q::ScanRow,
) -> Option<RepoAccess> {
    let (org, project, repo) = (tenant.org_id?, scan.project_id?, scan.target_repo.clone()?);
    deps.github.app()?;
    let p = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { crate::db::queries::projects::get(c, org, project).await })
    })
    .await
    .ok()??;
    let inst = p.github_installation_id?;
    if !p.repo_full_name?.eq_ignore_ascii_case(&repo) {
        return None;
    }
    // Scanning through the GitHub App (private repositories) is a paid
    // feature; without a plan the clone is anonymous (public repos only).
    let entitled = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(
            async move { crate::db::queries::billing::covering_kind(c, org, Some(project)).await },
        )
    })
    .await
    .ok()
    .flatten()
    .is_some();
    if !entitled {
        tracing::info!(scan_id = %scan.id, "project has no plan; cloning anonymously");
        return Some(RepoAccess::Unpaid);
    }
    match deps.github.installation_token(inst, &repo).await {
        Ok(t) => Some(RepoAccess::Token(t)),
        Err(e) => {
            tracing::warn!(scan_id = %scan.id, code = e.code(), "no installation token; cloning anonymously");
            None
        }
    }
}

enum RepoAccess {
    Token(crate::config::Secret),
    /// Linked to the GitHub App but without a plan.
    Unpaid,
}

/// Refreshes the shared offline vulnerability DB volume (network on, no
/// customer code mounted).
pub async fn refresh_vulndb(cfg: &SandboxConfig) -> anyhow::Result<()> {
    let spec = RunSpec::new(
        "vulndb",
        &cfg.scanner_image,
        vec!["/opt/shipgate/bin/refresh-vulndb.sh".into()],
        cfg,
    )
    .net(Net::Bridge)
    .mount(&cfg.vulndb_volume, "/db", false)
    .memory_mb(cfg.scan_memory_limit_mb.max(1024));
    let mut spec = spec;
    spec.timeout = Duration::from_secs(1800);
    let out = docker_sandbox::run(cfg, spec).await?;
    if out.success() {
        tracing::info!("vulnerability DB refreshed");
        Ok(())
    } else {
        anyhow::bail!(
            "refresh exited with {:?}: {}",
            out.exit_code,
            out.stderr.lines().last().unwrap_or_default()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::orchestrator::TestUser;

    #[test]
    fn jobs_from_older_releases_parse_and_recovery_flag_round_trips() {
        let old = r#"{"scan_id":"00000000-0000-0000-0000-000000000001","only":null,"sealed_auth":null,"enqueued_at":1}"#;
        let mut job: Job = serde_json::from_str(old).expect("pre-Phase-6 job still parses");
        assert!(!job.recovered);
        job.recovered = true;
        let back: Job = serde_json::from_str(&serde_json::to_string(&job).unwrap()).unwrap();
        assert!(back.recovered);
    }

    #[test]
    fn auth_is_sealed_and_bound_to_the_scan() {
        let cipher = EnvelopeCipher::new(&[7u8; 32]).unwrap();
        let id = Uuid::new_v4();
        let auth = AuthSimConfig {
            login_path: Some("/login".into()),
            user_a: TestUser {
                email: "a@test.dev".into(),
                password: "pa-secret".into(),
            },
            user_b: TestUser {
                email: "b@test.dev".into(),
                password: "pb-secret".into(),
            },
            allow_mutation: false,
        };
        let sealed = seal_auth(&cipher, id, &auth).unwrap();
        assert!(!sealed.contains("pa-secret"));
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&sealed)
            .unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("a@test.dev"));
        let opened = open_auth(&cipher, id, &sealed).unwrap();
        assert_eq!(opened.user_b.password, "pb-secret");
        // Bound to the scan id: replaying it onto another scan fails.
        assert!(open_auth(&cipher, Uuid::new_v4(), &sealed).is_none());
    }
}
