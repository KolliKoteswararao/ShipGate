//! Scan + finding queries. Always called inside a tenant transaction:
//! `TenantCtx::guest_scan(id)` for anonymous scans, `TenantCtx::org(..)` for
//! tenant scans. RLS decides visibility; these queries never widen it.

use serde::Serialize;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::engine::types::FindingDraft;

#[derive(Debug, Clone, Serialize)]
pub struct ScanRow {
    pub id: Uuid,
    pub org_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub target_url: Option<String>,
    pub target_repo: Option<String>,
    pub commit_sha: Option<String>,
    pub scan_mode: String,
    pub status: String,
    pub score: Option<i32>,
    pub grade: Option<String>,
    pub launch_blocked: bool,
    pub error_code: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingRow {
    pub id: Uuid,
    pub check_number: i16,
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
    pub ai_prompt: Option<String>,
    pub fix_pr_url: Option<String>,
}

pub async fn insert_guest(
    conn: &mut PgConnection,
    id: Uuid,
    target_url: Option<&str>,
    target_repo: Option<&str>,
    guest_ip_hash: &str,
) -> sqlx::Result<()> {
    sqlx::query!(
        r#"INSERT INTO scans (id, target_url, target_repo, scan_mode, guest_ip_hash)
           VALUES ($1, $2, $3, 'guest', $4)"#,
        id,
        target_url,
        target_repo,
        guest_ip_hash
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn insert_tenant(
    conn: &mut PgConnection,
    id: Uuid,
    org_id: Uuid,
    project_id: Option<Uuid>,
    target_url: Option<&str>,
    target_repo: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query!(
        r#"INSERT INTO scans (id, org_id, project_id, target_url, target_repo, scan_mode, requested_by)
           VALUES ($1, $2, $3, $4, $5, 'full', app.current_user_id())"#,
        id,
        org_id,
        project_id,
        target_url,
        target_repo
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn get(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<Option<ScanRow>> {
    sqlx::query_as!(
        ScanRow,
        r#"SELECT id, org_id, project_id, target_url, target_repo, commit_sha, scan_mode, status,
                  score, grade, launch_blocked, error_code, started_at, completed_at, created_at
           FROM scans WHERE id = $1"#,
        id
    )
    .fetch_optional(conn)
    .await
}

pub async fn findings(conn: &mut PgConnection, scan_id: Uuid) -> sqlx::Result<Vec<FindingRow>> {
    sqlx::query_as!(
        FindingRow,
        r#"SELECT id, check_number, check_key, status, severity, title, plain_english_impact,
                  file_path, line_start, line_end, redacted_proof, remediation_steps,
                  ai_diff, ai_prompt, fix_pr_url
           FROM scan_findings WHERE scan_id = $1
           ORDER BY check_number,
                    array_position(ARRAY['critical','high','medium','low','info'], severity),
                    created_at"#,
        scan_id
    )
    .fetch_all(conn)
    .await
}

/// (status, severity) of every finding: the input to scoring.
pub async fn status_severities(
    conn: &mut PgConnection,
    scan_id: Uuid,
) -> sqlx::Result<Vec<(String, String)>> {
    let rows = sqlx::query!(
        r#"SELECT status, severity FROM scan_findings
           WHERE scan_id = $1 AND check_key <> 'full_audit'"#,
        scan_id
    )
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|r| (r.status, r.severity)).collect())
}

/// Moves a completed scan back to `queued` for re-verification. Returns false
/// when the scan is not completed (already running, or another re-verify won).
pub async fn mark_requeued(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<bool> {
    let r = sqlx::query!(
        "UPDATE scans SET status = 'queued' WHERE id = $1 AND status = 'completed'",
        id
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn mark_running(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query!(
        r#"UPDATE scans SET status = 'running', started_at = COALESCE(started_at, now()),
                  error_code = NULL
           WHERE id = $1"#,
        id
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn set_commit(conn: &mut PgConnection, id: Uuid, sha: &str) -> sqlx::Result<()> {
    sqlx::query!("UPDATE scans SET commit_sha = $2 WHERE id = $1", id, sha)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn complete(
    conn: &mut PgConnection,
    id: Uuid,
    score: i32,
    grade: &str,
    launch_blocked: bool,
) -> sqlx::Result<()> {
    sqlx::query!(
        r#"UPDATE scans SET status = 'completed', score = $2, grade = $3, launch_blocked = $4,
                  completed_at = now()
           WHERE id = $1"#,
        id,
        score,
        grade,
        launch_blocked
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn fail(conn: &mut PgConnection, id: Uuid, code: &str) -> sqlx::Result<()> {
    sqlx::query!(
        r#"UPDATE scans SET status = 'failed', error_code = $2, completed_at = now()
           WHERE id = $1"#,
        id,
        code
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn delete_check(
    conn: &mut PgConnection,
    scan_id: Uuid,
    check_key: &str,
) -> sqlx::Result<u64> {
    let r = sqlx::query!(
        "DELETE FROM scan_findings WHERE scan_id = $1 AND check_key = $2",
        scan_id,
        check_key
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected())
}

pub async fn insert_finding(
    conn: &mut PgConnection,
    scan_id: Uuid,
    f: &FindingDraft,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar!(
        r#"INSERT INTO scan_findings
             (scan_id, check_number, check_key, status, severity, title, plain_english_impact,
              file_path, line_start, line_end, redacted_proof, remediation_steps)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
           RETURNING id"#,
        scan_id,
        f.check.number(),
        f.check.key(),
        f.status.as_str(),
        f.severity.as_str(),
        f.title,
        f.impact,
        f.file_path,
        f.line_start,
        f.line_end,
        f.proof,
        f.remediation
    )
    .fetch_one(conn)
    .await
}

/// Worker bootstrap: which tenant context a queued scan needs.
/// Returns `(org_id, requested_by)`; `None` when the scan does not exist.
pub async fn route(
    conn: &mut PgConnection,
    scan_id: Uuid,
) -> sqlx::Result<Option<(Option<Uuid>, Option<Uuid>)>> {
    let row = sqlx::query!(
        r#"SELECT org_id, requested_by FROM app.scan_route($1)"#,
        scan_id
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|r| (r.org_id, r.requested_by)))
}

pub async fn is_guest(conn: &mut PgConnection, scan_id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar!(r#"SELECT app.is_guest_scan($1) AS "g!""#, scan_id)
        .fetch_one(conn)
        .await
}

/// Requires `TenantCtx::user(..)`: the scan's org when the user is a member.
pub async fn org_for_member(conn: &mut PgConnection, scan_id: Uuid) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar!(r#"SELECT app.scan_org_for_member($1) AS "o""#, scan_id)
        .fetch_one(conn)
        .await
}

/// A CI Ship-Gate scan of one commit (`pr_number` set for the PR head).
#[allow(clippy::too_many_arguments)]
pub async fn insert_pr_gate(
    conn: &mut PgConnection,
    id: Uuid,
    org_id: Uuid,
    project_id: Uuid,
    target_repo: &str,
    commit_sha: &str,
    base_sha: Option<&str>,
    pr_number: Option<i32>,
) -> sqlx::Result<()> {
    sqlx::query!(
        r#"INSERT INTO scans (id, org_id, project_id, target_repo, commit_sha, base_sha, pr_number,
                              scan_mode, requested_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 'pr_gate', app.current_user_id())"#,
        id,
        org_id,
        project_id,
        target_repo,
        commit_sha,
        base_sha,
        pr_number
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// The newest completed scan of `project` at exactly `commit_sha`.
pub async fn completed_at_commit(
    conn: &mut PgConnection,
    project_id: Uuid,
    commit_sha: &str,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar!(
        r#"SELECT id FROM scans
           WHERE project_id = $1 AND commit_sha = $2 AND status = 'completed'
           ORDER BY completed_at DESC LIMIT 1"#,
        project_id,
        commit_sha
    )
    .fetch_optional(conn)
    .await
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFinding {
    pub check_key: String,
    pub title: String,
    pub file_path: Option<String>,
    pub severity: String,
    /// `registry-verifier` marks the slopsquatting (hallucinated package) guard.
    pub source: Option<String>,
}

/// Failing findings that can block a merge: criticals and suspect packages.
pub async fn gate_findings(
    conn: &mut PgConnection,
    scan_id: Uuid,
) -> sqlx::Result<Vec<GateFinding>> {
    sqlx::query_as!(
        GateFinding,
        r#"SELECT check_key, title, file_path, severity, redacted_proof->>'source' AS source
           FROM scan_findings
           WHERE scan_id = $1 AND status = 'fail'
             AND (severity = 'critical' OR redacted_proof->>'source' = 'registry-verifier')
           ORDER BY check_number, title"#,
        scan_id
    )
    .fetch_all(conn)
    .await
}
