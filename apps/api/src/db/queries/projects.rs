//! Project, dashboard and badge queries. Tenant queries run inside
//! `TenantCtx::org(..)` (RLS decides visibility); `public_badge` is the single
//! anonymous read and goes through a SECURITY DEFINER function that only
//! returns what a public badge shows.

use serde::Serialize;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct ProjectRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    pub slug: String,
    pub repo_full_name: Option<String>,
    pub staging_url: Option<String>,
    pub badge_public: bool,
    pub ci_gate_enabled: bool,
    pub github_installation_id: Option<i64>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub github_linked_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// A project with the verdict of its most recent scan (any status).
#[derive(Debug, Clone, Serialize)]
pub struct ProjectSummary {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub repo_full_name: Option<String>,
    pub staging_url: Option<String>,
    pub badge_public: bool,
    pub latest_scan_id: Option<Uuid>,
    pub latest_status: Option<String>,
    pub latest_score: Option<i32>,
    pub latest_grade: Option<String>,
    pub latest_launch_blocked: Option<bool>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub latest_completed_at: Option<OffsetDateTime>,
}

/// One point of the score timeline.
#[derive(Debug, Clone, Serialize)]
pub struct HistoryPoint {
    pub scan_id: Uuid,
    pub commit_sha: Option<String>,
    pub score: Option<i32>,
    pub grade: Option<String>,
    pub launch_blocked: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub id: Uuid,
    pub project_id: Option<Uuid>,
    pub target_url: Option<String>,
    pub target_repo: Option<String>,
    pub status: String,
    pub score: Option<i32>,
    pub grade: Option<String>,
    pub launch_blocked: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
}

/// Raw inputs of the security streak card.
#[derive(Debug, Clone, Copy)]
pub struct StreakInputs {
    pub first_completed_at: Option<OffsetDateTime>,
    pub last_secret_leak_at: Option<OffsetDateTime>,
    pub critical_blocked: i64,
}

#[derive(Debug, Clone)]
pub struct PublicBadge {
    pub project_name: String,
    pub grade: Option<String>,
    pub score: Option<i32>,
    pub launch_blocked: Option<bool>,
    pub verified_at: Option<OffsetDateTime>,
}

pub async fn list(conn: &mut PgConnection, org_id: Uuid) -> sqlx::Result<Vec<ProjectSummary>> {
    sqlx::query_as!(
        ProjectSummary,
        r#"SELECT p.id, p.name, p.slug, p.repo_full_name, p.staging_url, p.badge_public,
                  s.id AS "latest_scan_id?", s.status AS "latest_status?",
                  s.score AS "latest_score?", s.grade AS "latest_grade?",
                  s.launch_blocked AS "latest_launch_blocked?",
                  s.completed_at AS "latest_completed_at?"
           FROM projects p
           LEFT JOIN LATERAL (
               SELECT id, status, score, grade, launch_blocked, completed_at
               FROM scans WHERE project_id = p.id
               ORDER BY created_at DESC LIMIT 1
           ) s ON true
           WHERE p.org_id = $1
           ORDER BY p.created_at DESC"#,
        org_id
    )
    .fetch_all(conn)
    .await
}

/// Records the GitHub App installation that covers the project's repository.
/// RLS limits this to owners/admins of the active org.
pub async fn link_github(
    conn: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
    installation_id: i64,
    linked_by: Uuid,
) -> sqlx::Result<bool> {
    let r = sqlx::query!(
        r#"UPDATE projects
           SET github_installation_id = $3, github_linked_by = $4, github_linked_at = now()
           WHERE id = $1 AND org_id = $2 AND repo_full_name IS NOT NULL"#,
        id,
        org_id,
        installation_id,
        linked_by
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn unlink_github(conn: &mut PgConnection, org_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    let r = sqlx::query!(
        r#"UPDATE projects
           SET github_installation_id = NULL, github_linked_by = NULL, github_linked_at = NULL
           WHERE id = $1 AND org_id = $2"#,
        id,
        org_id
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn insert(
    conn: &mut PgConnection,
    org_id: Uuid,
    name: &str,
    slug: &str,
    repo_full_name: Option<&str>,
    staging_url: Option<&str>,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar!(
        r#"INSERT INTO projects (org_id, name, slug, repo_full_name, staging_url)
           VALUES ($1, $2, $3, $4, $5) RETURNING id"#,
        org_id,
        name,
        slug,
        repo_full_name,
        staging_url
    )
    .fetch_one(conn)
    .await
}

pub async fn get(
    conn: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
) -> sqlx::Result<Option<ProjectRow>> {
    sqlx::query_as!(
        ProjectRow,
        r#"SELECT id, org_id, name, slug, repo_full_name, staging_url, badge_public,
                  ci_gate_enabled, github_installation_id, github_linked_at, created_at
           FROM projects WHERE id = $1 AND org_id = $2"#,
        id,
        org_id
    )
    .fetch_optional(conn)
    .await
}

/// Completed scans of a project, newest first.
pub async fn history(
    conn: &mut PgConnection,
    project_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<HistoryPoint>> {
    sqlx::query_as!(
        HistoryPoint,
        r#"SELECT id AS scan_id, commit_sha, score, grade, launch_blocked, completed_at
           FROM scans
           WHERE project_id = $1 AND status = 'completed'
           ORDER BY completed_at DESC NULLS LAST
           LIMIT $2"#,
        project_id,
        limit
    )
    .fetch_all(conn)
    .await
}

/// Streak inputs over the given projects' completed scans. "Secret leak" means
/// a failing hidden-API-key or git-history-secret finding; "critical blocked"
/// counts distinct critical failures (check, title, file) that ShipGate caught.
pub async fn streak(conn: &mut PgConnection, project_ids: &[Uuid]) -> sqlx::Result<StreakInputs> {
    let row = sqlx::query!(
        r#"SELECT
             (SELECT min(s.completed_at) FROM scans s
               WHERE s.project_id = ANY($1) AND s.status = 'completed') AS first_completed_at,
             (SELECT max(s.completed_at) FROM scans s
               JOIN scan_findings f ON f.scan_id = s.id
               WHERE s.project_id = ANY($1) AND s.status = 'completed'
                 AND f.status = 'fail' AND f.check_key IN ('api_keys', 'git_secrets'))
               AS last_secret_leak_at,
             (SELECT count(*) FROM (
                SELECT DISTINCT f.check_key, f.title, coalesce(f.file_path, '')
                FROM scans s JOIN scan_findings f ON f.scan_id = s.id
                WHERE s.project_id = ANY($1) AND s.status = 'completed'
                  AND f.status = 'fail' AND f.severity = 'critical') d) AS "critical_blocked!""#,
        project_ids
    )
    .fetch_one(conn)
    .await?;
    Ok(StreakInputs {
        first_completed_at: row.first_completed_at,
        last_secret_leak_at: row.last_secret_leak_at,
        critical_blocked: row.critical_blocked,
    })
}

/// The org's most recent scans (any project, or none).
pub async fn recent_scans(
    conn: &mut PgConnection,
    org_id: Uuid,
    limit: i64,
) -> sqlx::Result<Vec<ScanSummary>> {
    sqlx::query_as!(
        ScanSummary,
        r#"SELECT id, project_id, target_url, target_repo, status, score, grade, launch_blocked,
                  created_at, completed_at
           FROM scans WHERE org_id = $1
           ORDER BY created_at DESC
           LIMIT $2"#,
        org_id,
        limit
    )
    .fetch_all(conn)
    .await
}

/// Anonymous: no tenant context is needed or set.
pub async fn public_badge(
    conn: &mut PgConnection,
    slug: &str,
) -> sqlx::Result<Option<PublicBadge>> {
    sqlx::query_as!(
        PublicBadge,
        r#"SELECT project_name AS "project_name!", grade, score, launch_blocked, verified_at
           FROM app.public_badge($1)"#,
        slug
    )
    .fetch_optional(conn)
    .await
}

/// Whole days without a secret leak, measured from the last leak or, if there
/// never was one, from the first completed scan. `None` before any scan.
pub fn days_without_leak(s: &StreakInputs, now: OffsetDateTime) -> Option<i64> {
    let since = s.last_secret_leak_at.or(s.first_completed_at)?;
    Some((now - since).whole_days().max(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    #[test]
    fn streak_counts_from_last_leak_then_first_scan() {
        let now = OffsetDateTime::now_utc();
        let none = StreakInputs {
            first_completed_at: None,
            last_secret_leak_at: None,
            critical_blocked: 0,
        };
        assert_eq!(days_without_leak(&none, now), None);
        let clean = StreakInputs {
            first_completed_at: Some(now - Duration::days(9)),
            ..none
        };
        assert_eq!(days_without_leak(&clean, now), Some(9));
        let leaked = StreakInputs {
            last_secret_leak_at: Some(now - Duration::hours(30)),
            ..clean
        };
        assert_eq!(days_without_leak(&leaked, now), Some(1));
    }
}
