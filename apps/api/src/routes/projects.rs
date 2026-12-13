//! Org-scoped project and dashboard endpoints.
//!
//! * `GET  /api/v1/orgs/{org_id}/projects`        projects + latest verdicts + streak
//! * `POST /api/v1/orgs/{org_id}/projects`        create a project (owner/admin)
//! * `GET  /api/v1/orgs/{org_id}/projects/{id}`   project, score timeline, streak
//! * `GET  /api/v1/orgs/{org_id}/scans`           the org's recent scans
//!
//! Every handler asserts membership itself and RLS enforces it again; a
//! non-member gets 404, never 403, so org and project ids cannot be probed.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;
use validator::Validate;

use crate::db::queries::{audit, orgs, projects as q};
use crate::db::{tenant_tx, TenantCtx};
use crate::engine::workspace::valid_repo;
use crate::error::{AppError, ValidatedJson};
use crate::middleware::auth::AuthUser;
use crate::middleware::ssrf_guard;
use crate::state::AppState;

const HISTORY_POINTS: i64 = 30;
const RECENT_SCANS: i64 = 20;

fn validate_repo(r: &str) -> Result<(), validator::ValidationError> {
    if valid_repo(r) {
        Ok(())
    } else {
        Err(validator::ValidationError::new("repo"))
    }
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateProject {
    #[validate(length(min = 1, max = 120))]
    pub name: String,
    #[validate(length(min = 3, max = 201), custom(function = "validate_repo"))]
    pub repo_full_name: Option<String>,
    #[validate(length(min = 8, max = 2048))]
    pub staging_url: Option<String>,
}

/// URL-safe project slug: sanitized name prefix plus a random suffix, matching
/// the `projects.slug` CHECK constraint (`[a-z0-9-]`, 1..64, no edge hyphens).
pub fn project_slug(name: &str) -> String {
    let words: Vec<String> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let mut base: String = words.join("-").chars().take(48).collect();
    while base.ends_with('-') {
        base.pop();
    }
    let suffix = crate::crypto::hex(&crate::crypto::random_bytes::<3>());
    if base.is_empty() {
        format!("project-{suffix}")
    } else {
        format!("{base}-{suffix}")
    }
}

/// The streak card, computed from the raw inputs.
fn streak_json(s: &q::StreakInputs) -> serde_json::Value {
    json!({
        "days_without_secret_leak": q::days_without_leak(s, OffsetDateTime::now_utc()),
        "critical_blocked": s.critical_blocked,
    })
}

async fn assert_member(c: &mut sqlx::PgConnection, org: Uuid) -> Result<String, AppError> {
    orgs::member_role(c, org).await?.ok_or(AppError::NotFound)
}

pub async fn list(
    State(state): State<AppState>,
    user: AuthUser,
    Path(org): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let (projects, streak) = tenant_tx(&state.db, TenantCtx::org(user.user_id, org), move |c| {
        Box::pin(async move {
            assert_member(c, org).await?;
            let projects = q::list(c, org).await?;
            let ids: Vec<Uuid> = projects.iter().map(|p| p.id).collect();
            let streak = q::streak(c, &ids).await?;
            Ok((projects, streak))
        })
    })
    .await?;
    Ok(Json(
        json!({ "projects": projects, "streak": streak_json(&streak) }),
    ))
}

pub async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    Path(org): Path<Uuid>,
    ValidatedJson(req): ValidatedJson<CreateProject>,
) -> Result<impl IntoResponse, AppError> {
    let staging_url = match req.staging_url.as_deref() {
        Some(raw) => Some(
            ssrf_guard::resolve_public_target_with(raw.trim(), &state.cfg.sandbox.ssrf_dev_allow)
                .await
                .map_err(|_| AppError::BadRequest("staging_url must be a public http(s) URL"))?
                .url
                .to_string(),
        ),
        None => None,
    };
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("name must not be blank"));
    }
    let slug = project_slug(&name);
    let uid = user.user_id;
    let repo = req.repo_full_name.clone();
    let project = tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            let role = assert_member(c, org).await?;
            if role == "member" {
                // Only owners/admins create projects (RLS WITH CHECK agrees).
                return Err(AppError::NotFound);
            }
            let id = q::insert(
                c,
                org,
                &name,
                &slug,
                repo.as_deref(),
                staging_url.as_deref(),
            )
            .await?;
            audit::record(
                c,
                Some(org),
                Some(uid),
                "project.create",
                Some("project"),
                Some(id),
                json!({}),
            )
            .await?;
            q::get(c, org, id).await?.ok_or(AppError::NotFound)
        })
    })
    .await?;
    Ok((StatusCode::CREATED, Json(json!({ "project": project }))))
}

pub async fn get(
    State(state): State<AppState>,
    user: AuthUser,
    Path((org, id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let (project, history, streak) =
        tenant_tx(&state.db, TenantCtx::org(user.user_id, org), move |c| {
            Box::pin(async move {
                assert_member(c, org).await?;
                let project = q::get(c, org, id).await?.ok_or(AppError::NotFound)?;
                let history = q::history(c, id, HISTORY_POINTS).await?;
                let streak = q::streak(c, &[id]).await?;
                Ok((project, history, streak))
            })
        })
        .await?;
    Ok(Json(json!({
        "project": project,
        "history": history,
        "streak": streak_json(&streak),
    })))
}

pub async fn recent_scans(
    State(state): State<AppState>,
    user: AuthUser,
    Path(org): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let scans = tenant_tx(&state.db, TenantCtx::org(user.user_id, org), move |c| {
        Box::pin(async move {
            assert_member(c, org).await?;
            Ok(q::recent_scans(c, org, RECENT_SCANS).await?)
        })
    })
    .await?;
    Ok(Json(json!({ "scans": scans })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slug_ok(s: &str) -> bool {
        let re_ok = !s.is_empty()
            && s.len() <= 64
            && !s.starts_with('-')
            && !s.ends_with('-')
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        re_ok
    }

    #[test]
    fn slugs_always_satisfy_the_db_constraint() {
        for name in [
            "My App",
            "  --Weird__Name!!  ",
            "日本語だけ",
            &"x".repeat(200),
            "a-b-c-",
        ] {
            let s = project_slug(name);
            assert!(slug_ok(&s), "bad slug {s:?} for {name:?}");
        }
        assert!(project_slug("My App").starts_with("my-app-"));
        assert!(project_slug("日本語だけ").starts_with("project-"));
    }

    #[test]
    fn create_rejects_unknown_fields_and_bad_repos() {
        assert!(serde_json::from_str::<CreateProject>(r#"{"name":"a","org_id":"x"}"#).is_err());
        let r: CreateProject =
            serde_json::from_str(r#"{"name":"a","repo_full_name":"../x"}"#).unwrap();
        assert!(r.validate().is_err());
    }
}
