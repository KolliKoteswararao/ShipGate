//! CI Ship-Gate: a GitHub Check Run on every pull request of a project whose
//! gate is on. It scans the PR head and the base commit (or reuses a completed
//! scan of the base), and fails the check when the PR introduces a Critical
//! finding or a hallucinated (non-existent) package. With branch protection
//! requiring "ShipGate Ship-Gate", that failure blocks the merge.
//!
//! The job only starts from a webhook whose `X-Hub-Signature-256` verified.
//! It runs in the tenant context of the owner/admin who switched the gate on,
//! so every database read and write stays under RLS. Any failure to scan
//! completes the check as `failure` (fail closed) with the reason.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::orchestrator::{self, ScanCtx, ScanError, ScanParams};
use super::queue::WorkerDeps;
use super::workspace::{self, Checkout};
use crate::config::Secret;
use crate::db::queries::{billing, scans as q};
use crate::db::{with_tenant_tx, TenantCtx};
use crate::github::CheckOutput;

pub const GATE_QUEUE_KEY: &str = "sg:queue:prgate";
const JOB_MAX_AGE_SECS: i64 = 6 * 3600;
const MAX_LISTED: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateJob {
    pub project_id: Uuid,
    pub org_id: Uuid,
    pub acting_user: Uuid,
    pub installation_id: i64,
    pub repo: String,
    pub pr_number: u32,
    pub head_sha: String,
    pub base_sha: String,
    pub enqueued_at: i64,
}

pub async fn enqueue(redis: &mut ConnectionManager, job: &GateJob) -> redis::RedisResult<()> {
    let s = serde_json::to_string(job).map_err(|e| {
        redis::RedisError::from((
            redis::ErrorKind::TypeError,
            "job serialization",
            e.to_string(),
        ))
    })?;
    redis.lpush::<_, _, ()>(GATE_QUEUE_KEY, s).await
}

/// One gate worker (each job runs up to two full scans).
pub async fn spawn(deps: WorkerDeps, frontend_url: url::Url) -> anyhow::Result<()> {
    let pkey = format!("sg:queue:prgate:processing:{}", deps.instance);
    {
        // Crash recovery: anything this instance was running goes back.
        let mut c = deps.redis.clone();
        loop {
            let moved: Option<String> = redis::cmd("LMOVE")
                .arg(&pkey)
                .arg(GATE_QUEUE_KEY)
                .arg("RIGHT")
                .arg("LEFT")
                .query_async(&mut c)
                .await?;
            if moved.is_none() {
                break;
            }
        }
    }
    tokio::spawn(async move {
        loop {
            let mut conn = match deps.redis_client.get_multiplexed_async_connection().await {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(error = %e, "gate queue connection failed; retrying");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };
            loop {
                if super::lifecycle::draining() {
                    super::lifecycle::park().await;
                }
                let popped: redis::RedisResult<Option<String>> = redis::cmd("BLMOVE")
                    .arg(GATE_QUEUE_KEY)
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
                        tracing::warn!(error = %e, "gate queue read failed; reconnecting");
                        break;
                    }
                };
                let _running = super::lifecycle::InFlight::start();
                match serde_json::from_str::<GateJob>(&raw) {
                    Ok(job) => process(&deps, &frontend_url, job).await,
                    Err(_) => tracing::error!("dropping malformed gate job"),
                }
                let mut c = deps.redis.clone();
                let _: redis::RedisResult<i64> = c.lrem(&pkey, 1, &raw).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    Ok(())
}

/// What the gate decided, ready for the check run and the PR comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub conclusion: &'static str,
    pub output: CheckOutput,
}

pub async fn process(deps: &WorkerDeps, frontend: &url::Url, job: GateJob) {
    if time::OffsetDateTime::now_utc().unix_timestamp() - job.enqueued_at > JOB_MAX_AGE_SECS {
        tracing::warn!(repo = %job.repo, pr = job.pr_number, "dropping stale gate job");
        return;
    }
    if !workspace::valid_repo(&job.repo)
        || !workspace::valid_sha(&job.head_sha)
        || !workspace::valid_sha(&job.base_sha)
    {
        tracing::warn!("gate job with invalid repository or commit dropped");
        return;
    }
    let token = match deps.github.gate_token(job.installation_id, &job.repo).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(repo = %job.repo, code = e.code(), "no gate token; is the Checks permission granted to the App?");
            return;
        }
    };
    let details = frontend
        .join(&format!("projects/{}", job.project_id))
        .map(|u| u.to_string())
        .unwrap_or_else(|_| frontend.to_string());
    let check_id = match deps
        .github
        .create_check_run(
            token.expose(),
            &job.repo,
            &job.head_sha,
            &details,
            &job.project_id.to_string(),
        )
        .await
    {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(repo = %job.repo, code = e.code(), "could not create the check run");
            return;
        }
    };

    let verdict = run_gate(deps, frontend, &job, &token).await;
    if let Err(e) = deps
        .github
        .complete_check_run(
            token.expose(),
            &job.repo,
            check_id,
            verdict.conclusion,
            &verdict.output,
        )
        .await
    {
        tracing::warn!(repo = %job.repo, code = e.code(), "could not complete the check run");
    }
    let comment = format!("### {}\n\n{}", verdict.output.title, verdict.output.summary);
    if let Err(e) = deps
        .github
        .upsert_pr_comment(token.expose(), &job.repo, job.pr_number, &comment)
        .await
    {
        tracing::warn!(repo = %job.repo, code = e.code(), "could not post the PR summary comment");
    }
    tracing::info!(repo = %job.repo, pr = job.pr_number, conclusion = verdict.conclusion, "ship-gate check completed");
}

fn failed(title: &str, why: &str) -> Verdict {
    Verdict {
        conclusion: "failure",
        output: CheckOutput {
            title: title.to_string(),
            summary: format!("{why}\n\nShipGate fails closed: the check passes again once a scan of this commit completes."),
        },
    }
}

async fn run_gate(
    deps: &WorkerDeps,
    frontend: &url::Url,
    job: &GateJob,
    token: &Secret,
) -> Verdict {
    let tenant = TenantCtx::org(job.acting_user, job.org_id);
    let (org, project) = (job.org_id, job.project_id);
    let entitled = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { billing::covering_kind(c, org, Some(project)).await })
    })
    .await;
    match entitled {
        Ok(Some(_)) => {}
        Ok(None) => {
            return Verdict {
                conclusion: "neutral",
                output: CheckOutput {
                    title: "Ship-Gate needs an active ShipGate plan".into(),
                    summary: "The CI Ship-Gate is part of the Audit Pass and the Solo and Agency plans. Buy one on the Billing page to turn PR checks on.".into(),
                },
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "gate entitlement lookup failed");
            return failed("Ship-Gate could not start", "ShipGate could not read this project's plan.");
        }
    }

    let head = match scan_commit(deps, job, tenant, token, &job.head_sha, Some(job.pr_number)).await
    {
        Ok(id) => id,
        Err(code) => {
            return failed(
                "Ship-Gate could not scan this pull request",
                &format!("The scan of `{}` failed (`{code}`).", short(&job.head_sha)),
            )
        }
    };
    let base_sha = job.base_sha.clone();
    let reuse = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move { q::completed_at_commit(c, project, &base_sha).await })
    })
    .await
    .ok()
    .flatten();
    let base = match reuse {
        Some(id) => id,
        None => match scan_commit(deps, job, tenant, token, &job.base_sha, None).await {
            Ok(id) => id,
            Err(code) => {
                return failed(
                    "Ship-Gate could not scan the base branch",
                    &format!(
                        "The scan of base `{}` failed (`{code}`).",
                        short(&job.base_sha)
                    ),
                )
            }
        },
    };
    let loaded = with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move {
            Ok::<_, sqlx::Error>((
                q::gate_findings(c, head).await?,
                q::gate_findings(c, base).await?,
            ))
        })
    })
    .await;
    let (head_f, base_f) = match loaded {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "gate findings lookup failed");
            return failed(
                "Ship-Gate could not compare results",
                "ShipGate could not read the scan results.",
            );
        }
    };
    let link = frontend
        .join(&format!("scan/{head}"))
        .map(|u| u.to_string())
        .unwrap_or_default();
    decide(&head_f, &base_f, &link)
}

/// Pure decision: block on any blocking finding in `head` that `base` lacks.
pub fn decide(head: &[q::GateFinding], base: &[q::GateFinding], link: &str) -> Verdict {
    let key = |f: &q::GateFinding| (f.check_key.clone(), f.title.clone(), f.file_path.clone());
    let before: BTreeSet<_> = base.iter().map(key).collect();
    let new: Vec<&q::GateFinding> = head.iter().filter(|f| !before.contains(&key(f))).collect();
    let existing = head.len() - new.len();
    if new.is_empty() {
        let mut summary =
            "This pull request adds no Critical finding and no hallucinated package.".to_string();
        if existing > 0 {
            summary.push_str(&format!(
                "\n\n{existing} blocking issue(s) already on the base branch are not counted against this PR."
            ));
        }
        summary.push_str(&format!("\n\n[Full 19-point report]({link})"));
        return Verdict {
            conclusion: "success",
            output: CheckOutput {
                title: "Cleared: no new launch blockers".into(),
                summary,
            },
        };
    }
    let mut summary = String::from("This pull request introduces:\n\n");
    for f in new.iter().take(MAX_LISTED) {
        let what = if f.source.as_deref() == Some("registry-verifier") {
            "hallucinated package"
        } else {
            "critical"
        };
        let at = f
            .file_path
            .as_deref()
            .map(|p| format!(" in `{}`", p.replace('`', "")))
            .unwrap_or_default();
        summary.push_str(&format!(
            "- **{what}** ({}): {}{at}\n",
            f.check_key,
            f.title.replace(['\n', '\r'], " ")
        ));
    }
    if new.len() > MAX_LISTED {
        summary.push_str(&format!("- …and {} more\n", new.len() - MAX_LISTED));
    }
    summary.push_str(&format!(
        "\nFix these before merging. [Open the report and 1-click fixes]({link})"
    ));
    Verdict {
        conclusion: "failure",
        output: CheckOutput {
            title: format!("Launch blocked: {} new blocking issue(s)", new.len()),
            summary,
        },
    }
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(8)]
}

/// Runs a full scan of one commit and returns the scan id once completed.
async fn scan_commit(
    deps: &WorkerDeps,
    job: &GateJob,
    tenant: TenantCtx,
    token: &Secret,
    sha: &str,
    pr: Option<u32>,
) -> Result<Uuid, &'static str> {
    let id = Uuid::new_v4();
    let (org, project, repo, sha_s, base) = (
        job.org_id,
        job.project_id,
        job.repo.clone(),
        sha.to_string(),
        pr.map(|_| job.base_sha.clone()),
    );
    let pr_i32 = pr.and_then(|n| i32::try_from(n).ok());
    with_tenant_tx(&deps.db, tenant, move |c| {
        Box::pin(async move {
            q::insert_pr_gate(c, id, org, project, &repo, &sha_s, base.as_deref(), pr_i32).await
        })
    })
    .await
    .map_err(|_| "internal_error")?;
    let ctx = Arc::new(ScanCtx::new(ScanParams {
        scan_id: id,
        tenant,
        db: deps.db.clone(),
        redis: deps.redis.clone(),
        http: deps.http.clone(),
        sandbox: deps.sandbox.clone(),
        repo: Some(job.repo.clone()),
        target_url: None,
        auth: None,
        repo_token: Some(token.clone()),
        checkout: Some(Checkout {
            sha: sha.to_string(),
            pr_number: pr,
        }),
    }));
    let result = orchestrator::run(ctx.clone(), None).await;
    orchestrator::cleanup(&ctx).await;
    match result {
        Ok(_) => Ok(id),
        Err(ScanError::Fatal(code)) => {
            orchestrator::fail(&ctx, code).await;
            Err(code)
        }
        Err(ScanError::Db(e)) => {
            tracing::error!(error = %e, "gate scan failed on database error");
            orchestrator::fail(&ctx, "internal_error").await;
            Err("internal_error")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(check: &str, title: &str, path: Option<&str>, source: Option<&str>) -> q::GateFinding {
        q::GateFinding {
            check_key: check.into(),
            title: title.into(),
            file_path: path.map(Into::into),
            severity: "critical".into(),
            source: source.map(Into::into),
        }
    }

    #[test]
    fn only_new_blockers_fail_the_check() {
        let base = vec![f(
            "api_keys",
            "Stripe live key in client bundle",
            Some("app/page.tsx"),
            Some("gitleaks"),
        )];
        let same = base.clone();
        let v = decide(&same, &base, "https://app/scan/1");
        assert_eq!(v.conclusion, "success");
        assert!(v
            .output
            .summary
            .contains("1 blocking issue(s) already on the base"));

        let mut head = base.clone();
        head.push(f(
            "dependencies",
            "Dependency `left-padz` does not exist on npm",
            Some("package.json"),
            Some("registry-verifier"),
        ));
        head.push(f(
            "access_control",
            "User B can read User A's note",
            None,
            Some("auth-sim"),
        ));
        let v = decide(&head, &base, "https://app/scan/2");
        assert_eq!(v.conclusion, "failure");
        assert_eq!(v.output.title, "Launch blocked: 2 new blocking issue(s)");
        assert!(v
            .output
            .summary
            .contains("**hallucinated package** (dependencies)"));
        assert!(v.output.summary.contains("**critical** (access_control)"));
        assert!(!v.output.summary.contains("Stripe live key"));
    }

    #[test]
    fn the_same_flaw_moved_to_another_file_counts_as_new() {
        let base = vec![f("database_security", "SQL injection", Some("a.js"), None)];
        let head = vec![f("database_security", "SQL injection", Some("b.js"), None)];
        assert_eq!(decide(&head, &base, "l").conclusion, "failure");
    }

    #[test]
    fn long_lists_are_capped_and_text_cannot_break_markdown_code() {
        let head: Vec<_> = (0..25)
            .map(|i| {
                f(
                    "xss_protection",
                    &format!("eval #{i}\nInjected"),
                    Some("x`y.js"),
                    None,
                )
            })
            .collect();
        let v = decide(&head, &[], "l");
        assert!(v.output.summary.contains("…and 5 more"));
        assert!(!v.output.summary.contains("\nInjected"));
        assert!(v.output.summary.contains("`xy.js`"));
    }
}
