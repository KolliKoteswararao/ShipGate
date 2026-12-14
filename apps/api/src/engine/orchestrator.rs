//! Runs the 19 checks for one scan in parallel (`tokio::task::JoinSet`),
//! streaming progress events and persisting findings as each check finishes.
//!
//! Heavy scanner containers are shared between checks through lazily
//! initialised artifacts (`OnceCell`), so opengrep, gitleaks, osv/trivy,
//! nuclei and the auth simulator each run at most once per scan, and at most
//! `DOCKER_PER_SCAN` containers run at the same time for one scan.

use std::sync::Arc;
use std::time::Instant;

use redis::aio::ConnectionManager;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::{Mutex, OnceCell, Semaphore};
use tokio::task::JoinSet;
use uuid::Uuid;
use validator::Validate;

use super::checks;
use super::docker_sandbox;
use super::events::{now_ts, EventSink, ScanEvent};
use super::live::{Live, LiveSnapshot};
use super::policy::Policy;
use super::registry::{self, PackageCheck};
use super::scanners::{self, AuthSimReport, NucleiHit, RuleHit, SecretHit, VulnHit};
use super::scoring::{self, ScoreCard};
use super::types::{CheckKey, CheckResult, FindingDraft, Severity, Status};
use super::workspace::{self, Workspace};
use crate::config::SandboxConfig;
use crate::db::queries::scans as q;
use crate::db::{with_tenant_tx, TenantCtx};
use crate::middleware::ssrf_guard;

const DOCKER_PER_SCAN: usize = 2;
const MAX_FINDINGS_PER_CHECK: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct TestUser {
    #[validate(email, length(max = 254))]
    pub email: String,
    #[validate(length(min = 1, max = 256))]
    pub password: String,
}

/// Staging test accounts for the 2-user BOLA simulation. Never persisted in
/// the database: they travel sealed (AES-256-GCM) inside the queue job and
/// reach the sandbox over stdin only.
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct AuthSimConfig {
    #[validate(length(min = 1, max = 200), custom(function = "validate_path"))]
    pub login_path: Option<String>,
    #[validate(nested)]
    pub user_a: TestUser,
    #[validate(nested)]
    pub user_b: TestUser,
    /// Allow an empty-body PATCH replay as User B (no data is changed).
    #[serde(default)]
    pub allow_mutation: bool,
}

fn validate_path(p: &str) -> Result<(), validator::ValidationError> {
    if p.starts_with('/') && !p.starts_with("//") && !p.contains("://") && !p.contains('\\') {
        Ok(())
    } else {
        Err(validator::ValidationError::new("path"))
    }
}

pub type Artifact<T> = Result<Arc<T>, String>;

/// Everything one scan needs. Shared (`Arc`) by all check tasks.
pub struct ScanCtx {
    pub scan_id: Uuid,
    pub tenant: TenantCtx,
    pub db: PgPool,
    pub redis: ConnectionManager,
    pub http: reqwest::Client,
    pub sandbox: Arc<SandboxConfig>,
    pub events: EventSink,
    pub repo: Option<String>,
    pub target_url: Option<String>,
    pub auth: Option<AuthSimConfig>,
    /// Installation token for a project linked to the GitHub App (private
    /// repositories); `None` clones anonymously.
    repo_token: Option<crate::config::Secret>,
    /// A fixed commit to scan (CI Ship-Gate); `None` scans the default branch.
    checkout: Option<workspace::Checkout>,
    docker: Semaphore,
    workspace: OnceCell<Artifact<Workspace>>,
    live: OnceCell<Result<Option<Arc<Live>>, String>>,
    snapshot: OnceCell<Option<Arc<LiveSnapshot>>>,
    opengrep: OnceCell<Artifact<Vec<RuleHit>>>,
    secrets_tree: OnceCell<Artifact<Vec<SecretHit>>>,
    secrets_history: OnceCell<Artifact<Vec<SecretHit>>>,
    vulns: OnceCell<Artifact<Vec<VulnHit>>>,
    nuclei: OnceCell<Artifact<Vec<NucleiHit>>>,
    auth_sim: OnceCell<Artifact<AuthSimReport>>,
    registry: OnceCell<Artifact<Vec<PackageCheck>>>,
}

pub struct ScanParams {
    pub scan_id: Uuid,
    pub tenant: TenantCtx,
    pub db: PgPool,
    pub redis: ConnectionManager,
    pub http: reqwest::Client,
    pub sandbox: Arc<SandboxConfig>,
    pub repo: Option<String>,
    pub target_url: Option<String>,
    pub auth: Option<AuthSimConfig>,
    pub repo_token: Option<crate::config::Secret>,
    pub checkout: Option<workspace::Checkout>,
}

impl ScanCtx {
    pub fn new(p: ScanParams) -> Self {
        Self {
            events: EventSink::new(p.redis.clone(), p.scan_id),
            scan_id: p.scan_id,
            tenant: p.tenant,
            db: p.db,
            redis: p.redis,
            http: p.http,
            sandbox: p.sandbox,
            repo: p.repo,
            target_url: p.target_url,
            auth: p.auth,
            repo_token: p.repo_token,
            checkout: p.checkout,
            docker: Semaphore::new(DOCKER_PER_SCAN),
            workspace: OnceCell::new(),
            live: OnceCell::new(),
            snapshot: OnceCell::new(),
            opengrep: OnceCell::new(),
            secrets_tree: OnceCell::new(),
            secrets_history: OnceCell::new(),
            vulns: OnceCell::new(),
            nuclei: OnceCell::new(),
            auth_sim: OnceCell::new(),
            registry: OnceCell::new(),
        }
    }

    pub async fn log(&self, check: CheckKey, line: impl Into<String>) {
        self.events
            .emit(&ScanEvent::TelemetryLog {
                check_key: check.key(),
                line: line.into(),
                ts: now_ts(),
            })
            .await;
    }

    pub fn has_repo(&self) -> bool {
        self.repo.is_some()
    }

    pub fn has_url(&self) -> bool {
        self.target_url.is_some()
    }

    pub async fn workspace(&self) -> Artifact<Workspace> {
        let Some(repo) = self.repo.clone() else {
            return Err("no repository attached to this scan".into());
        };
        self.workspace
            .get_or_init(|| async {
                let _p = self.docker.acquire().await;
                let source = match &self.repo_token {
                    Some(t) => workspace::CloneSource {
                        base_url: "https://github.com",
                        token: Some(t),
                    },
                    None => workspace::CloneSource::public(&self.sandbox),
                };
                workspace::prepare(
                    &self.sandbox,
                    self.scan_id,
                    &repo,
                    source,
                    self.checkout.as_ref(),
                )
                .await
                .map(Arc::new)
                .map_err(|e| e.code().to_string())
            })
            .await
            .clone()
    }

    /// The repository's `.shipgateignore` (empty without a repository).
    pub async fn policy(&self) -> Policy {
        match self.workspace().await {
            Ok(ws) => ws
                .inventory
                .policy_file
                .as_deref()
                .map(Policy::parse)
                .unwrap_or_default(),
            Err(_) => Policy::default(),
        }
    }

    /// Re-resolves the target at scan time (DNS may have changed since the
    /// request was accepted) and builds the pinned client.
    pub async fn live(&self) -> Result<Option<Arc<Live>>, String> {
        let Some(url) = self.target_url.clone() else {
            return Ok(None);
        };
        self.live
            .get_or_init(|| async {
                let t = ssrf_guard::resolve_public_target_with(&url, &self.sandbox.ssrf_dev_allow)
                    .await
                    .map_err(|e| e.to_string())?;
                Live::new(t)
                    .map(|l| Some(Arc::new(l)))
                    .map_err(|_| "client".to_string())
            })
            .await
            .clone()
    }

    pub async fn snapshot(&self) -> Option<Arc<LiveSnapshot>> {
        self.snapshot
            .get_or_init(|| async {
                let live = self.live().await.ok().flatten()?;
                live.snapshot().await.map(Arc::new)
            })
            .await
            .clone()
    }

    async fn with_workspace<T, F, Fut>(&self, cell: &OnceCell<Artifact<T>>, f: F) -> Artifact<T>
    where
        F: FnOnce(Arc<SandboxConfig>, String) -> Fut,
        Fut: std::future::Future<Output = Result<T, scanners::ScannerError>>,
    {
        cell.get_or_init(|| async {
            let ws = self.workspace().await?;
            let _p = self.docker.acquire().await;
            f(self.sandbox.clone(), ws.volume.clone())
                .await
                .map(Arc::new)
                .map_err(|e| e.to_string())
        })
        .await
        .clone()
    }

    pub async fn opengrep(&self) -> Artifact<Vec<RuleHit>> {
        self.with_workspace(&self.opengrep, |c, v| async move {
            scanners::opengrep(&c, &v).await
        })
        .await
    }

    pub async fn secrets_tree(&self) -> Artifact<Vec<SecretHit>> {
        self.with_workspace(&self.secrets_tree, |c, v| async move {
            scanners::gitleaks_tree(&c, &v).await
        })
        .await
    }

    pub async fn secrets_history(&self) -> Artifact<Vec<SecretHit>> {
        self.with_workspace(&self.secrets_history, |c, v| async move {
            scanners::gitleaks_history(&c, &v).await
        })
        .await
    }

    pub async fn vulns(&self) -> Artifact<Vec<VulnHit>> {
        self.with_workspace(&self.vulns, |c, v| async move {
            let osv = scanners::osv(&c, &v).await;
            let trivy = scanners::trivy(&c, &v).await;
            match (osv, trivy) {
                (Ok(o), Ok(t)) => Ok(scanners::merge_vulns(o, t)),
                (Ok(o), Err(e)) | (Err(e), Ok(o)) => {
                    tracing::warn!(error = %e, "one dependency scanner failed; using the other");
                    Ok(o)
                }
                (Err(e), Err(_)) => Err(e),
            }
        })
        .await
    }

    pub async fn registry(&self) -> Artifact<Vec<PackageCheck>> {
        self.registry
            .get_or_init(|| async {
                let ws = self.workspace().await?;
                let pkgs: Vec<_> = ws
                    .inventory
                    .manifests
                    .iter()
                    .filter_map(|m| registry::Ecosystem::parse(&m.ecosystem).map(|e| (e, m)))
                    .flat_map(|(e, m)| {
                        m.dependencies
                            .iter()
                            .chain(m.dev_dependencies.iter())
                            .map(move |d| (e, d.clone(), m.path.clone()))
                    })
                    .collect();
                Ok(Arc::new(
                    registry::verify(self.http.clone(), self.redis.clone(), pkgs).await,
                ))
            })
            .await
            .clone()
    }

    pub async fn nuclei(&self) -> Artifact<Vec<NucleiHit>> {
        self.nuclei
            .get_or_init(|| async {
                let live = self
                    .live()
                    .await?
                    .ok_or("no live URL attached to this scan")?;
                let ip = live.target.addrs.first().ok_or("unresolved")?.ip();
                let _p = self.docker.acquire().await;
                scanners::nuclei(&self.sandbox, live.base().as_str(), &live.target.host, ip)
                    .await
                    .map(Arc::new)
                    .map_err(|e| e.to_string())
            })
            .await
            .clone()
    }

    pub async fn auth_sim(&self) -> Artifact<AuthSimReport> {
        self.auth_sim
            .get_or_init(|| async {
                let live = self.live().await?.ok_or("no live URL attached to this scan")?;
                let ip = live.target.addrs.first().ok_or("unresolved")?.ip();
                let snap = self.snapshot().await;
                let supabase = snap.as_ref().and_then(|s| s.supabase.clone());
                if self.auth.is_none() && supabase.is_none() {
                    return Err("no staging test accounts and no public Supabase config".to_string());
                }
                let mut input = serde_json::json!({
                    "target_url": live.base().as_str(),
                    "timeout_ms": 20000,
                });
                if let Some((url, key)) = supabase {
                    // The Supabase host is a second outbound target: vet it too.
                    if ssrf_guard::resolve_public_target(&url).await.is_ok() {
                        input["supabase"] = serde_json::json!({ "url": url, "anon_key": key });
                    }
                }
                if let Some(a) = &self.auth {
                    input["login_path"] = serde_json::json!(a.login_path.clone().unwrap_or_else(|| "/login".into()));
                    input["user_a"] = serde_json::json!({ "email": a.user_a.email, "password": a.user_a.password });
                    input["user_b"] = serde_json::json!({ "email": a.user_b.email, "password": a.user_b.password });
                    input["allow_mutation"] = serde_json::json!(a.allow_mutation);
                }
                // Development/staging only (config refuses SCAN_DEV_CA_FILE in
                // production): the browser must trust the same private CA the
                // live checks trust, or every staging login fails on TLS.
                if let Some(path) = &self.sandbox.dev_ca_file {
                    let pem = tokio::fs::read_to_string(path)
                        .await
                        .map_err(|_| "development CA file is unreadable".to_string())?;
                    input["dev_ca_pem"] = serde_json::json!(pem);
                }
                let _p = self.docker.acquire().await;
                scanners::auth_sim(&self.sandbox, &input, &live.target.host, ip)
                    .await
                    .map(Arc::new)
                    .map_err(|e| e.to_string())
            })
            .await
            .clone()
    }

    async fn persist(&self, findings: Vec<FindingDraft>) -> Result<Option<Uuid>, sqlx::Error> {
        let scan_id = self.scan_id;
        with_tenant_tx(&self.db, self.tenant, move |c| {
            Box::pin(async move {
                let mut first = None;
                for f in &findings {
                    let id = q::insert_finding(c, scan_id, f).await?;
                    first.get_or_insert(id);
                }
                Ok::<_, sqlx::Error>(first)
            })
        })
        .await
    }
}

/// Turns a check result into the rows that get stored: the findings (capped,
/// worst first), or one `pass` / `skipped` row so every check is accounted for.
pub fn rows_for(key: CheckKey, mut r: CheckResult) -> Vec<FindingDraft> {
    if let Some(reason) = r.skipped.take().filter(|_| r.findings.is_empty()) {
        return vec![FindingDraft::new(
            key,
            Status::Skipped,
            Severity::Info,
            format!("{} was not run", key.title()),
        )
        .impact(reason)
        .fix("Attach the missing input (repository or live URL) and re-run the scan.")];
    }
    if r.findings.is_empty() {
        return vec![FindingDraft::new(
            key,
            Status::Pass,
            Severity::Info,
            format!("{}: no issues found", key.title()),
        )
        .impact("ShipGate found no problems for this check.")
        .fix("No action needed.")];
    }
    r.findings.sort_by(|a, b| {
        let rank = |s: Status| match s {
            Status::Fail => 0,
            Status::Warn => 1,
            _ => 2,
        };
        rank(a.status)
            .cmp(&rank(b.status))
            .then(b.severity.cmp(&a.severity))
    });
    r.findings.truncate(MAX_FINDINGS_PER_CHECK);
    r.findings
}

fn summarize(rows: &[FindingDraft]) -> (Status, Severity) {
    let status = if rows.iter().any(|f| f.status == Status::Fail) {
        Status::Fail
    } else if rows.iter().any(|f| f.status == Status::Warn) {
        Status::Warn
    } else if rows.iter().all(|f| f.status == Status::Skipped) {
        Status::Skipped
    } else {
        Status::Pass
    };
    let severity = rows
        .iter()
        .filter(|f| matches!(f.status, Status::Fail | Status::Warn))
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);
    (status, severity)
}

fn parse_pairs(rows: &[(String, String)]) -> Vec<(Status, Severity)> {
    rows.iter()
        .map(|(st, sev)| {
            let status = match st.as_str() {
                "fail" => Status::Fail,
                "warn" => Status::Warn,
                "skipped" => Status::Skipped,
                _ => Status::Pass,
            };
            (status, Severity::parse(sev).unwrap_or(Severity::Info))
        })
        .collect()
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("{0}")]
    Fatal(&'static str),
}

/// Runs every check (or just `only`, for re-verification) and finalises the scan.
pub async fn run(ctx: Arc<ScanCtx>, only: Option<CheckKey>) -> Result<ScoreCard, ScanError> {
    let started = Instant::now();
    let scan_id = ctx.scan_id;
    with_tenant_tx(&ctx.db, ctx.tenant, move |c| {
        Box::pin(async move { q::mark_running(c, scan_id).await })
    })
    .await?;

    let keys: Vec<CheckKey> = match only {
        Some(k) if k != CheckKey::FullAudit => vec![k],
        _ => CheckKey::ALL
            .into_iter()
            .filter(|k| *k != CheckKey::FullAudit)
            .collect(),
    };
    if only.is_some() {
        for k in &keys {
            let key = k.key();
            with_tenant_tx(&ctx.db, ctx.tenant, move |c| {
                Box::pin(async move { q::delete_check(c, scan_id, key).await })
            })
            .await?;
        }
    }
    ctx.events
        .emit(&ScanEvent::ScanStarted {
            scan_id,
            checks: (keys.len() + 1) as u8,
            ts: now_ts(),
        })
        .await;

    // A repository scan must clone successfully; otherwise nothing is honest.
    if ctx.has_repo() {
        match ctx.workspace().await {
            Ok(ws) => {
                if let Some(sha) = ws.commit_sha.clone() {
                    with_tenant_tx(&ctx.db, ctx.tenant, move |c| {
                        Box::pin(async move { q::set_commit(c, scan_id, &sha).await })
                    })
                    .await?;
                }
            }
            Err(code) if !ctx.has_url() => {
                let code: &'static str = if code == "repo_clone_failed" {
                    "repo_clone_failed"
                } else {
                    "sandbox_unavailable"
                };
                return Err(ScanError::Fatal(code));
            }
            Err(code) => {
                tracing::warn!(scan_id = %scan_id, %code, "repo unavailable; continuing with live checks only")
            }
        }
    }

    // Seed with the stored results of the other checks when re-verifying, so
    // the running score reflects the whole scan.
    let baseline: Vec<(Status, Severity)> = if only.is_some() {
        let rows = with_tenant_tx(&ctx.db, ctx.tenant, move |c| {
            Box::pin(async move { q::status_severities(c, scan_id).await })
        })
        .await?;
        parse_pairs(&rows)
    } else {
        Vec::new()
    };
    let tally = Arc::new(Mutex::new(baseline));

    let mut set: JoinSet<Result<(), sqlx::Error>> = JoinSet::new();
    for key in keys {
        let ctx = ctx.clone();
        let tally = tally.clone();
        set.spawn(async move {
            ctx.events
                .emit(&ScanEvent::CheckStarted {
                    check_number: key.number(),
                    check_key: key.key(),
                    message: key.start_message(),
                    ts: now_ts(),
                })
                .await;
            let mut result = checks::run(key, &ctx).await;
            ctx.policy().await.apply(&mut result);
            for line in &result.telemetry {
                ctx.log(key, line.clone()).await;
            }
            let rows = rows_for(key, result);
            let (status, severity) = summarize(&rows);
            let count = rows
                .iter()
                .filter(|f| matches!(f.status, Status::Fail | Status::Warn))
                .count();
            let pairs: Vec<_> = rows.iter().map(|f| (f.status, f.severity)).collect();
            let first_id = ctx.persist(rows).await?;
            let running = {
                let mut t = tally.lock().await;
                t.extend(pairs);
                scoring::score(t.iter().copied()).score
            };
            ctx.events
                .emit(&ScanEvent::CheckCompleted {
                    check_number: key.number(),
                    check_key: key.key(),
                    status: status.as_str(),
                    severity: severity.as_str(),
                    finding_id: first_id,
                    finding_count: count,
                    running_score: running,
                    ts: now_ts(),
                })
                .await;
            Ok(())
        });
    }
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                set.abort_all();
                return Err(ScanError::Db(e));
            }
            Err(e) => {
                tracing::error!(scan_id = %scan_id, error = %e, "check task panicked");
                set.abort_all();
                return Err(ScanError::Fatal("check_crashed"));
            }
        }
    }

    // Check 19: the aggregate verdict, computed from what is stored.
    ctx.events
        .emit(&ScanEvent::CheckStarted {
            check_number: CheckKey::FullAudit.number(),
            check_key: CheckKey::FullAudit.key(),
            message: CheckKey::FullAudit.start_message(),
            ts: now_ts(),
        })
        .await;
    let rows = with_tenant_tx(&ctx.db, ctx.tenant, move |c| {
        Box::pin(async move {
            q::delete_check(c, scan_id, CheckKey::FullAudit.key()).await?;
            q::status_severities(c, scan_id).await
        })
    })
    .await?;
    let card = scoring::score(parse_pairs(&rows));
    let mut audit = checks::full_audit(&card, &rows);
    if let Some(note) = ctx.policy().await.disclosure() {
        audit.impact.push_str("\n\n");
        audit.impact.push_str(&note);
    }
    let audit_status = audit.status;
    let audit_sev = audit.severity;
    let audit_id = ctx.persist(vec![audit]).await?;
    with_tenant_tx(&ctx.db, ctx.tenant, move |c| {
        Box::pin(async move {
            q::complete(c, scan_id, card.score, card.grade, card.launch_blocked).await
        })
    })
    .await?;
    ctx.events
        .emit(&ScanEvent::CheckCompleted {
            check_number: CheckKey::FullAudit.number(),
            check_key: CheckKey::FullAudit.key(),
            status: audit_status.as_str(),
            severity: audit_sev.as_str(),
            finding_id: audit_id,
            finding_count: usize::from(card.launch_blocked),
            running_score: card.score,
            ts: now_ts(),
        })
        .await;
    ctx.events
        .emit(&ScanEvent::ScanCompleted {
            score: card.score,
            grade: card.grade,
            launch_blocked: card.launch_blocked,
            critical_count: card.critical_count,
            high_count: card.high_count,
            duration_ms: started.elapsed().as_millis() as u64,
        })
        .await;
    Ok(card)
}

/// Destroys the scan's workspace volume (the cloned code) unconditionally.
pub async fn cleanup(ctx: &ScanCtx) {
    if ctx.has_repo() {
        docker_sandbox::remove_volume(&ctx.sandbox, &workspace::volume_name(ctx.scan_id)).await;
    }
}

/// Marks the scan failed and tells subscribers.
pub async fn fail(ctx: &ScanCtx, code: &'static str) {
    let scan_id = ctx.scan_id;
    let res = with_tenant_tx(&ctx.db, ctx.tenant, move |c| {
        Box::pin(async move { q::fail(c, scan_id, code).await })
    })
    .await;
    if let Err(e) = res {
        tracing::error!(scan_id = %scan_id, error = %e, "could not mark scan failed");
    }
    ctx.events
        .emit(&ScanEvent::ScanFailed {
            error: code,
            ts: now_ts(),
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_check_produces_at_least_one_row() {
        let pass = rows_for(CheckKey::CorsSettings, CheckResult::default());
        assert_eq!(pass.len(), 1);
        assert_eq!(pass[0].status, Status::Pass);
        let skip = rows_for(CheckKey::CorsSettings, CheckResult::skipped("no live URL"));
        assert_eq!(skip[0].status, Status::Skipped);
        assert_eq!(skip[0].impact, "no live URL");
    }

    #[test]
    fn rows_are_worst_first_and_summarized() {
        let r = CheckResult {
            findings: vec![
                FindingDraft::warn(CheckKey::ApiKeys, Severity::Medium, "w"),
                FindingDraft::fail(CheckKey::ApiKeys, Severity::Low, "l"),
                FindingDraft::fail(CheckKey::ApiKeys, Severity::Critical, "c"),
            ],
            ..Default::default()
        };
        let rows = rows_for(CheckKey::ApiKeys, r);
        assert_eq!(rows[0].title, "c");
        assert_eq!(rows[2].title, "w");
        assert_eq!(summarize(&rows), (Status::Fail, Severity::Critical));
    }

    #[test]
    fn auth_config_rejects_unsafe_login_paths() {
        let mk = |p: &str| AuthSimConfig {
            login_path: Some(p.into()),
            user_a: TestUser {
                email: "a@test.dev".into(),
                password: "x".into(),
            },
            user_b: TestUser {
                email: "b@test.dev".into(),
                password: "y".into(),
            },
            allow_mutation: false,
        };
        assert!(mk("/login").validate().is_ok());
        for bad in [
            "//evil.example/login",
            "https://evil.example",
            "login",
            "/\\evil",
        ] {
            assert!(mk(bad).validate().is_err(), "{bad}");
        }
    }
}
