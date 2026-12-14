//! Background jobs for AI fixes and fix pull requests.
//!
//! Same durable-queue pattern as scans (`sg:queue:fixes`, per-instance
//! processing list, crash recovery). Jobs run in the worker, which is the only
//! process with Docker access; every DB access is inside the requesting user's
//! tenant context, so RLS applies to the worker too.

use std::sync::Arc;
use std::time::Duration;

use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::autofix::{self, ApplyOutcome, Claude, FixJson};
use super::docker_sandbox;
use super::queue::WorkerDeps;
use super::types::CheckKey;
use super::workspace::{self, CloneSource};
use crate::config::Secret;
use crate::db::queries::fixes::{self as fq, FixResult, FixTarget};
use crate::db::{with_tenant_tx, TenantCtx};
use crate::github::{fix_branch, GhError, TreeEntry};

pub const FIX_QUEUE_KEY: &str = "sg:queue:fixes";
const JOB_MAX_AGE_SECS: i64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixKind {
    Generate,
    OpenPr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixJob {
    pub kind: FixKind,
    pub finding_id: Uuid,
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub enqueued_at: i64,
}

/// Settings the fix jobs need beyond the scan worker's.
pub struct FixSettings {
    pub server_ai_key: Option<Secret>,
    pub model: String,
    pub frontend_url: url::Url,
    pub claude: Claude,
}

fn processing_key(instance: &str) -> String {
    format!("sg:queue:fixproc:{instance}")
}

pub async fn enqueue(
    redis: &mut redis::aio::ConnectionManager,
    job: &FixJob,
) -> redis::RedisResult<()> {
    let s = serde_json::to_string(job).map_err(|e| {
        redis::RedisError::from((redis::ErrorKind::TypeError, "job", e.to_string()))
    })?;
    redis.lpush::<_, _, ()>(FIX_QUEUE_KEY, s).await
}

pub async fn spawn(deps: WorkerDeps, workers: usize) -> anyhow::Result<()> {
    // Crash recovery: anything this instance was working on goes back.
    let mut c = deps.redis.clone();
    loop {
        let v: Option<String> = redis::cmd("LMOVE")
            .arg(processing_key(&deps.instance))
            .arg(FIX_QUEUE_KEY)
            .arg("RIGHT")
            .arg("RIGHT")
            .query_async(&mut c)
            .await?;
        if v.is_none() {
            break;
        }
    }
    for n in 0..workers.max(1) {
        let d = deps.clone();
        tokio::spawn(async move { worker_loop(d, n).await });
    }
    tracing::info!(workers, "fix workers started");
    Ok(())
}

async fn worker_loop(deps: WorkerDeps, n: usize) {
    let pkey = processing_key(&deps.instance);
    loop {
        let mut conn = match deps.redis_client.get_multiplexed_async_connection().await {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(worker = n, error = %e, "fix queue connection failed; retrying");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        loop {
            if super::lifecycle::draining() {
                super::lifecycle::park().await;
            }
            let popped: redis::RedisResult<Option<String>> = redis::cmd("BLMOVE")
                .arg(FIX_QUEUE_KEY)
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
                    tracing::warn!(worker = n, error = %e, "fix queue read failed; reconnecting");
                    break;
                }
            };
            let _running = super::lifecycle::InFlight::start();
            match serde_json::from_str::<FixJob>(&raw) {
                Ok(job) => process(&deps, job).await,
                Err(_) => tracing::error!(worker = n, "dropping malformed fix job"),
            }
            let mut c = deps.redis.clone();
            let _: redis::RedisResult<i64> = c.lrem(&pkey, 1, &raw).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub async fn process(deps: &WorkerDeps, job: FixJob) {
    let id = job.finding_id;
    if time::OffsetDateTime::now_utc().unix_timestamp() - job.enqueued_at > JOB_MAX_AGE_SECS {
        tracing::warn!(finding_id = %id, "dropping stale fix job");
        return;
    }
    let tenant = TenantCtx::org(job.user_id, job.org_id);
    let volume = format!("sg-fix-{}", Uuid::new_v4().simple());
    let result = match job.kind {
        FixKind::Generate => generate(deps, tenant, id, &volume).await,
        FixKind::OpenPr => open_pr(deps, tenant, id, &volume).await,
    };
    docker_sandbox::remove_volume(&deps.sandbox, &volume).await;
    if let Err(code) = result {
        tracing::warn!(finding_id = %id, kind = ?job.kind, code, "fix job failed");
        let kind = job.kind;
        let r = with_tenant_tx(&deps.db, tenant, move |c| {
            Box::pin(async move {
                match kind {
                    FixKind::Generate => fq::fix_failed(c, id, code).await,
                    FixKind::OpenPr => fq::pr_failed(c, id, code).await,
                }
            })
        })
        .await;
        if let Err(e) = r {
            tracing::error!(finding_id = %id, error = %e, "could not record fix failure");
        }
    }
}

async fn load(deps: &WorkerDeps, tenant: TenantCtx, id: Uuid) -> Result<FixTarget, &'static str> {
    with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { fq::target(c, id).await })
    })
    .await
    .map_err(|_| "internal_error")?
    .ok_or("finding_not_found")
}

/// Installation token when the scan's repo is the project's linked repo.
async fn repo_token(deps: &WorkerDeps, t: &FixTarget) -> Result<Option<Secret>, &'static str> {
    let (Some(inst), Some(project_repo), Some(repo)) =
        (t.installation_id, &t.project_repo, &t.target_repo)
    else {
        return Ok(None);
    };
    if !project_repo.eq_ignore_ascii_case(repo) || deps.github.app().is_none() {
        return Ok(None);
    }
    deps.github
        .installation_token(inst, repo)
        .await
        .map(Some)
        .map_err(|e| e.code())
}

fn clone_source<'a>(deps: &'a WorkerDeps, token: Option<&'a Secret>) -> CloneSource<'a> {
    match token {
        Some(t) => CloneSource {
            base_url: "https://github.com",
            token: Some(t),
        },
        None => CloneSource::public(&deps.sandbox),
    }
}

async fn ai_key(
    deps: &WorkerDeps,
    tenant: TenantCtx,
    project: Option<Uuid>,
) -> Result<Secret, &'static str> {
    let org = tenant.org_id.ok_or("internal_error")?;
    let sealed = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { fq::org_ai_key(c, org).await })
    })
    .await
    .map_err(|_| "internal_error")?;
    if let Some((ct, nonce)) = sealed {
        let plain = deps
            .cipher
            .decrypt(&ct, &nonce, byok_aad(org).as_bytes())
            .map_err(|_| "ai_key_unreadable")?;
        return String::from_utf8(plain)
            .map(Secret::new)
            .map_err(|_| "ai_key_unreadable");
    }
    // ShipGate's own key only for paying orgs (the API checks this too).
    let entitled = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { crate::db::queries::billing::covering_kind(c, org, project).await })
    })
    .await
    .map_err(|_| "internal_error")?
    .is_some();
    if !entitled {
        return Err("plan_required_ai");
    }
    deps.fixes.server_ai_key.clone().ok_or("ai_not_configured")
}

/// Associated data binding an org's encrypted AI key to that org.
pub fn byok_aad(org: Uuid) -> String {
    format!("byok:anthropic:{org}")
}

async fn generate(
    deps: &WorkerDeps,
    tenant: TenantCtx,
    id: Uuid,
    volume: &str,
) -> Result<(), &'static str> {
    let started = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { fq::fix_running(c, id).await })
    })
    .await
    .map_err(|_| "internal_error")?;
    if !started {
        return Ok(()); // duplicate job or already handled
    }
    let t = load(deps, tenant, id).await?;
    let check = CheckKey::parse(&t.check_key).ok_or("not_fixable")?;
    let repo = t.target_repo.clone().ok_or("no_repository")?;
    if !autofix::fixable(check) || !matches!(t.status.as_str(), "fail" | "warn") {
        return Err("not_fixable");
    }
    let key = ai_key(deps, tenant, t.project_id).await?;
    let token = repo_token(deps, &t).await?;

    let at = t.commit_sha.clone().map(|sha| workspace::Checkout {
        sha,
        pr_number: None,
    });
    workspace::clone_into(
        &deps.sandbox,
        volume,
        &repo,
        &clone_source(deps, token.as_ref()),
        at.as_ref(),
    )
    .await
    .map_err(|e| match e {
        workspace::WorkspaceError::Sandbox(_) => "sandbox_unavailable",
        _ => "repo_unavailable",
    })?;

    let file = t.file_path.as_deref().and_then(autofix::safe_rel_path);
    let globs = autofix::context_globs(check, file);
    let mut context = match autofix::pack_context(&deps.sandbox, volume, &globs).await {
        Err("file_contains_secret") => {
            return save_manual_only(deps, tenant, &t, check, "file_contains_secret").await
        }
        other => other?,
    };
    if let Some(f) = file {
        if !autofix::context_has_file(&context, f) {
            // A secret gate (gitleaks or repomix) excluded it, or it is gone at
            // this commit: never send such a file to the model.
            return save_manual_only(deps, tenant, &t, check, "file_contains_secret").await;
        }
    }
    if context.len() > autofix::MAX_CONTEXT_CHARS {
        // Too large: keep only the finding's own file.
        if let Some(f) = file {
            context = autofix::pack_context(&deps.sandbox, volume, &[f.to_string()]).await?;
        }
        if context.len() > autofix::MAX_CONTEXT_CHARS {
            return save_manual_only(deps, tenant, &t, check, "context_too_large").await;
        }
    }

    let model = deps.fixes.model.clone();
    let mut messages = vec![serde_json::json!({
        "role": "user",
        "content": autofix::finding_prompt(&t, check, &context)
    })];
    let mut last: Option<(FixJson, String, bool)> = None;
    for attempt in 0..2 {
        let (fix, content) = deps
            .fixes
            .claude
            .generate(&key, &model, &messages)
            .await
            .map_err(|e| e.code())?;
        if fix.unified_git_diff.trim().is_empty() {
            last = Some((fix, String::new(), false));
            break;
        }
        let checked = match autofix::validate_diff(&fix.unified_git_diff) {
            Ok((normalized, _)) => {
                match autofix::apply_check(&deps.sandbox, volume, &normalized).await {
                    Ok(()) => Ok(normalized),
                    Err(git) => Err((normalized, git)),
                }
            }
            Err(why) => Err((fix.unified_git_diff.clone(), why.to_string())),
        };
        match checked {
            Ok(normalized) => {
                last = Some((fix, normalized, true));
                break;
            }
            Err((diff, why)) => {
                tracing::info!(finding_id = %id, attempt, "fix did not apply; {}", if attempt == 0 { "retrying once" } else { "saving as manual" });
                last = Some((fix, diff, false));
                messages.push(serde_json::json!({ "role": "assistant", "content": content }));
                messages.push(autofix::retry_message(&why));
            }
        }
    }
    let (fix, diff, valid) = last.ok_or("ai_bad_output")?;
    let clip = |s: &str, n: usize| -> String { s.chars().take(n).collect() };
    let explanation = clip(&fix.plain_english_explanation, 2000);
    let verification = clip(&fix.verification_step, 2000);
    let prompt = clip(&fix.claude_cursor_prompt, 16000);
    let diff = if diff.len() > autofix::MAX_DIFF_BYTES {
        String::new()
    } else {
        diff
    };
    let error = (!valid).then_some(if diff.is_empty() {
        "no_safe_patch"
    } else {
        "patch_does_not_apply"
    });
    with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move {
            fq::fix_done(
                c,
                id,
                &FixResult {
                    diff: &diff,
                    prompt: &prompt,
                    explanation: &explanation,
                    verification: &verification,
                    valid,
                    model: &model,
                    error,
                },
            )
            .await
        })
    })
    .await
    .map_err(|_| "internal_error")?;
    tracing::info!(finding_id = %id, valid, "fix generated");
    Ok(())
}

/// No AI call is possible for this finding: store the deterministic local-fix
/// prompt so the drawer still offers a copy-paste path.
async fn save_manual_only(
    deps: &WorkerDeps,
    tenant: TenantCtx,
    t: &FixTarget,
    check: CheckKey,
    code: &'static str,
) -> Result<(), &'static str> {
    let prompt = format!(
        "Fix this {sev} security finding from a ShipGate audit (check {num}, {name}).\n\
         {title}\nLocation: {loc}\nImpact: {impact}\nRemediation: {fix}\n\
         Make the smallest change that removes the issue, keep secrets in server-side \
         environment variables, and add a test or command that proves the fix.",
        sev = t.severity,
        num = check.number(),
        name = check.title(),
        title = t.title,
        loc = t.file_path.as_deref().unwrap_or("see finding"),
        impact = t.plain_english_impact,
        fix = t.remediation_steps,
    );
    let id = t.id;
    let model = deps.fixes.model.clone();
    with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move {
            fq::fix_done(
                c,
                id,
                &FixResult {
                    diff: "",
                    prompt: &prompt,
                    explanation: "",
                    verification: "",
                    valid: false,
                    model: &model,
                    error: Some(code),
                },
            )
            .await
        })
    })
    .await
    .map_err(|_| "internal_error")
}

async fn open_pr(
    deps: &WorkerDeps,
    tenant: TenantCtx,
    id: Uuid,
    volume: &str,
) -> Result<(), &'static str> {
    let started = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { fq::pr_running(c, id).await })
    })
    .await
    .map_err(|_| "internal_error")?;
    if !started {
        return Ok(());
    }
    let t = load(deps, tenant, id).await?;
    let org = tenant.org_id.ok_or("internal_error")?;
    let project = t.project_id;
    let entitled = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { crate::db::queries::billing::covering_kind(c, org, project).await })
    })
    .await
    .map_err(|_| "internal_error")?
    .is_some();
    if !entitled {
        return Err("plan_required_pr");
    }
    let check = CheckKey::parse(&t.check_key).ok_or("not_fixable")?;
    let repo = t.target_repo.clone().ok_or("no_repository")?;
    let raw_diff = t
        .ai_diff
        .clone()
        .filter(|_| t.ai_diff_valid)
        .ok_or("no_valid_fix")?;
    let (diff, files) = autofix::validate_diff(&raw_diff).map_err(|_| "no_valid_fix")?;
    let token = repo_token(deps, &t).await?.ok_or("github_not_linked")?;
    let gh = &deps.github;
    let meta = gh
        .repo(token.expose(), &repo)
        .await
        .map_err(|e: GhError| e.code())?;
    let base = meta.default_branch.clone();

    workspace::clone_into(
        &deps.sandbox,
        volume,
        &repo,
        &clone_source(deps, Some(&token)),
        None,
    )
    .await
    .map_err(|_| "repo_unavailable")?;
    // Prefer the default branch's current head; fall back to the scanned commit.
    let mut outcome = autofix::apply_and_read(&deps.sandbox, volume, &diff, &files, None).await?;
    if matches!(outcome, ApplyOutcome::Conflict) {
        if let Some(sha) = t.commit_sha.as_deref() {
            outcome =
                autofix::apply_and_read(&deps.sandbox, volume, &diff, &files, Some(sha)).await?;
        }
    }
    let ApplyOutcome::Applied { parent, files } = outcome else {
        return Err("patch_conflicts");
    };

    let tok = token.expose();
    let mut entries = Vec::with_capacity(files.len());
    for f in &files {
        let sha = match &f.content {
            Some(bytes) => Some(
                gh.create_blob(tok, &repo, bytes)
                    .await
                    .map_err(|e| e.code())?,
            ),
            None => None,
        };
        entries.push(TreeEntry {
            path: f.path.clone(),
            mode: if f.executable { "100755" } else { "100644" },
            kind: "blob",
            sha,
        });
    }
    let base_tree = gh
        .commit_tree(tok, &repo, &parent)
        .await
        .map_err(|e| e.code())?;
    let tree = gh
        .create_tree(tok, &repo, &base_tree, &entries)
        .await
        .map_err(|e| e.code())?;
    let title: String = format!("fix({}): {}", check.key(), t.title)
        .chars()
        .take(72)
        .collect();
    let explanation = t.ai_explanation.clone().unwrap_or_default();
    let message = format!(
        "{title}\n\n{explanation}\n\nGenerated by ShipGate auto-fix; the patch passed `git apply --check`."
    );
    let commit = gh
        .create_commit(tok, &repo, &message, &tree, &parent)
        .await
        .map_err(|e| e.code())?;
    let branch = fix_branch(check.key(), id);
    gh.upsert_branch(tok, &repo, &branch, &commit)
        .await
        .map_err(|e| e.code())?;

    let mut scan_link = deps.fixes.frontend_url.clone();
    scan_link.set_path(&format!("/scan/{}", t.scan_id));
    scan_link.set_fragment(Some(&format!("check={}", check.key())));
    let body = format!(
        "## ShipGate fix: {name} ({sev})\n\n**{title}**\n\n{explanation}\n\n\
         ### How to verify\n\n{verify}\n\n\
         ### Changed files\n\n{list}\n\n\
         This patch was written by AI from the minimal affected files and checked with \
         `git apply --check` before this PR was opened. Review it like any other change.\n\n\
         [Open the finding in ShipGate]({scan_link})",
        name = check.title(),
        sev = t.severity,
        title = t.title,
        verify = t
            .ai_verification
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Re-run this check in ShipGate after merging.".into()),
        list = files
            .iter()
            .map(|f| format!(
                "- `{}`{}",
                f.path,
                if f.content.is_none() {
                    " (deleted)"
                } else {
                    ""
                }
            ))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let pr_title: String = format!("ShipGate: fix {} ({})", check.title(), t.severity)
        .chars()
        .take(120)
        .collect();
    let url = gh
        .open_pull_request(tok, &repo, &branch, &base, &pr_title, &body)
        .await
        .map_err(|e| e.code())?;
    if !url.starts_with("https://github.com/") {
        return Err("github_rejected");
    }
    with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { fq::pr_opened(c, id, &url, &branch).await })
    })
    .await
    .map_err(|_| "internal_error")?;
    tracing::info!(finding_id = %id, "fix pull request opened");
    Ok(())
}

pub type SharedFixSettings = Arc<FixSettings>;
