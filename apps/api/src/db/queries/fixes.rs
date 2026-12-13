//! Auto-fix, fix-PR and org AI-key queries. Always inside `TenantCtx::org(..)`;
//! RLS limits every row to the active org.
//!
//! State machines (guarded in SQL so double clicks cannot double-queue):
//! * fix_state: NULL|ready|manual|failed -> queued -> running -> ready|manual|failed
//! * pr_state:  NULL|failed -> queued -> running -> opened|failed
//!   (only for a fix whose diff passed `git apply --check`)
//!
//! A `queued`/`running` state older than 15 minutes is treated as abandoned
//! (worker crash) and may be queued again.

use serde::Serialize;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

/// Everything the worker needs about one finding to fix it.
#[derive(Debug, Clone)]
pub struct FixTarget {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub check_key: String,
    pub status: String,
    pub severity: String,
    pub title: String,
    pub plain_english_impact: String,
    pub file_path: Option<String>,
    pub line_start: Option<i32>,
    pub line_end: Option<i32>,
    pub redacted_proof: serde_json::Value,
    pub remediation_steps: String,
    pub ai_diff: Option<String>,
    pub ai_diff_valid: bool,
    pub ai_explanation: Option<String>,
    pub ai_verification: Option<String>,
    pub fix_state: Option<String>,
    pub target_repo: Option<String>,
    pub commit_sha: Option<String>,
    pub project_id: Option<Uuid>,
    pub project_repo: Option<String>,
    pub installation_id: Option<i64>,
}

/// What the finding endpoints return (polled by the drawer).
#[derive(Debug, Clone, Serialize)]
pub struct FixView {
    pub id: Uuid,
    pub scan_id: Uuid,
    pub check_key: String,
    pub status: String,
    pub ai_diff: Option<String>,
    pub ai_prompt: Option<String>,
    pub ai_explanation: Option<String>,
    pub ai_verification: Option<String>,
    pub ai_diff_valid: bool,
    pub ai_model: Option<String>,
    pub fix_state: Option<String>,
    pub fix_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub fix_generated_at: Option<OffsetDateTime>,
    pub pr_state: Option<String>,
    pub pr_error: Option<String>,
    pub pr_branch: Option<String>,
    pub fix_pr_url: Option<String>,
    /// The scan's project is linked to the GitHub App (PRs possible).
    pub github_linked: bool,
}

pub async fn route_for_member(
    conn: &mut PgConnection,
    finding_id: Uuid,
) -> sqlx::Result<Option<(Uuid, Uuid)>> {
    let row = sqlx::query!(
        r#"SELECT scan_id AS "scan_id!", org_id AS "org_id!" FROM app.finding_route_for_member($1)"#,
        finding_id
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|r| (r.scan_id, r.org_id)))
}

pub async fn view(conn: &mut PgConnection, finding_id: Uuid) -> sqlx::Result<Option<FixView>> {
    sqlx::query_as!(
        FixView,
        r#"SELECT f.id, f.scan_id, f.check_key, f.status, f.ai_diff, f.ai_prompt,
                  f.ai_explanation, f.ai_verification, f.ai_diff_valid, f.ai_model,
                  f.fix_state, f.fix_error, f.fix_generated_at,
                  f.pr_state, f.pr_error, f.pr_branch, f.fix_pr_url,
                  (p.github_installation_id IS NOT NULL
                   AND lower(p.repo_full_name) = lower(s.target_repo)) AS "github_linked!"
           FROM scan_findings f
           JOIN scans s ON s.id = f.scan_id
           LEFT JOIN projects p ON p.id = s.project_id
           WHERE f.id = $1"#,
        finding_id
    )
    .fetch_optional(conn)
    .await
}

pub async fn target(conn: &mut PgConnection, finding_id: Uuid) -> sqlx::Result<Option<FixTarget>> {
    sqlx::query_as!(
        FixTarget,
        r#"SELECT f.id, f.scan_id, f.check_key, f.status, f.severity, f.title,
                  f.plain_english_impact, f.file_path, f.line_start, f.line_end,
                  f.redacted_proof, f.remediation_steps, f.ai_diff, f.ai_diff_valid,
                  f.ai_explanation, f.ai_verification, f.fix_state,
                  s.target_repo, s.commit_sha, s.project_id,
                  p.repo_full_name AS "project_repo?",
                  p.github_installation_id AS "installation_id?"
           FROM scan_findings f
           JOIN scans s ON s.id = f.scan_id
           LEFT JOIN projects p ON p.id = s.project_id
           WHERE f.id = $1"#,
        finding_id
    )
    .fetch_optional(conn)
    .await
}

pub async fn queue_fix(conn: &mut PgConnection, id: Uuid, user: Uuid) -> sqlx::Result<bool> {
    let r = sqlx::query!(
        r#"UPDATE scan_findings
           SET fix_state = 'queued', fix_error = NULL, fix_requested_by = $2,
               fix_updated_at = now()
           WHERE id = $1 AND status IN ('fail','warn')
             AND (fix_state IS NULL OR fix_state IN ('ready','manual','failed')
                  OR fix_updated_at < now() - interval '15 minutes')
             AND (pr_state IS NULL OR pr_state IN ('failed','opened')
                  OR pr_updated_at < now() - interval '15 minutes')"#,
        id,
        user
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn fix_running(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<bool> {
    let r = sqlx::query!(
        r#"UPDATE scan_findings SET fix_state = 'running', fix_updated_at = now()
           WHERE id = $1 AND fix_state = 'queued'"#,
        id
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub struct FixResult<'a> {
    pub diff: &'a str,
    pub prompt: &'a str,
    pub explanation: &'a str,
    pub verification: &'a str,
    pub valid: bool,
    pub model: &'a str,
    pub error: Option<&'a str>,
}

pub async fn fix_done(conn: &mut PgConnection, id: Uuid, r: &FixResult<'_>) -> sqlx::Result<()> {
    sqlx::query!(
        r#"UPDATE scan_findings
           SET ai_diff = $2, ai_prompt = $3, ai_explanation = $4, ai_verification = $5,
               ai_diff_valid = $6, ai_model = $7, fix_error = $8,
               fix_state = CASE WHEN $6 THEN 'ready' ELSE 'manual' END,
               fix_generated_at = now(), fix_updated_at = now(),
               pr_state = NULL, pr_error = NULL
           WHERE id = $1"#,
        id,
        r.diff,
        r.prompt,
        r.explanation,
        r.verification,
        r.valid,
        r.model,
        r.error
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn fix_failed(conn: &mut PgConnection, id: Uuid, code: &str) -> sqlx::Result<()> {
    sqlx::query!(
        r#"UPDATE scan_findings SET fix_state = 'failed', fix_error = $2, fix_updated_at = now()
           WHERE id = $1"#,
        id,
        code
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn queue_pr(conn: &mut PgConnection, id: Uuid, user: Uuid) -> sqlx::Result<bool> {
    let r = sqlx::query!(
        r#"UPDATE scan_findings
           SET pr_state = 'queued', pr_error = NULL, pr_requested_by = $2, pr_updated_at = now()
           WHERE id = $1 AND fix_state = 'ready' AND ai_diff_valid AND ai_diff IS NOT NULL
             AND (pr_state IS NULL OR pr_state = 'failed'
                  OR (pr_state IN ('queued','running') AND pr_updated_at < now() - interval '15 minutes'))"#,
        id,
        user
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn pr_running(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<bool> {
    let r = sqlx::query!(
        r#"UPDATE scan_findings SET pr_state = 'running', pr_updated_at = now()
           WHERE id = $1 AND pr_state = 'queued'"#,
        id
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn pr_opened(
    conn: &mut PgConnection,
    id: Uuid,
    url: &str,
    branch: &str,
) -> sqlx::Result<()> {
    sqlx::query!(
        r#"UPDATE scan_findings
           SET pr_state = 'opened', pr_error = NULL, fix_pr_url = $2, pr_branch = $3,
               pr_updated_at = now()
           WHERE id = $1"#,
        id,
        url,
        branch
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn pr_failed(conn: &mut PgConnection, id: Uuid, code: &str) -> sqlx::Result<()> {
    sqlx::query!(
        r#"UPDATE scan_findings SET pr_state = 'failed', pr_error = $2, pr_updated_at = now()
           WHERE id = $1"#,
        id,
        code
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// The org's own encrypted Anthropic key (ciphertext, nonce), if set.
pub async fn org_ai_key(
    conn: &mut PgConnection,
    org_id: Uuid,
) -> sqlx::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let row = sqlx::query!(
        r#"SELECT encrypted_byok_key, byok_nonce FROM organizations WHERE id = $1"#,
        org_id
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|r| r.encrypted_byok_key.zip(r.byok_nonce)))
}
