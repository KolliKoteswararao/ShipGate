//! Org-scoped project and dashboard endpoints.
//!
//! * `GET  /api/v1/orgs/{org_id}/projects`        projects + latest verdicts + streak
//! * `POST /api/v1/orgs/{org_id}/projects`        create a project (owner/admin)
//! * `GET  /api/v1/orgs/{org_id}/projects/{id}`   project, score timeline, streak
//! * `GET  /api/v1/orgs/{org_id}/scans`           the org's recent scans
//! * `POST   /api/v1/orgs/{org_id}/projects/{id}/github`  link the repo to the GitHub App
//! * `DELETE /api/v1/orgs/{org_id}/projects/{id}/github`  unlink it (owner/admin)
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

use crate::db::queries::{audit, orgs, projects as q, users};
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
    let github = github_json(&state, &project);
    Ok(Json(json!({
        "project": project,
        "history": history,
        "streak": streak_json(&streak),
        "github": github,
    })))
}

fn github_json(state: &AppState, p: &q::ProjectRow) -> serde_json::Value {
    json!({
        "configured": state.github.app().is_some(),
        "install_url": state.github.install_url(),
        "linked": p.github_installation_id.is_some(),
        "linked_at": p.github_linked_at.map(crate::certificate::rfc3339),
    })
}

/// The caller's own GitHub sign-in token, decrypted.
async fn user_github_token(
    state: &AppState,
    user: Uuid,
) -> Result<crate::config::Secret, AppError> {
    let mut conn = state.db.acquire().await?;
    let (account, ct, nonce) = users::github_token(&mut conn, user)
        .await?
        .ok_or(AppError::Conflict("github_sign_in_required"))?;
    let plain = state
        .cipher
        .decrypt(&ct, &nonce, format!("oauth:github:{account}").as_bytes())
        .map_err(|_| AppError::Conflict("github_sign_in_required"))?;
    String::from_utf8(plain)
        .map(crate::config::Secret::new)
        .map_err(|_| AppError::Conflict("github_sign_in_required"))
}

pub async fn link_github(
    State(state): State<AppState>,
    user: AuthUser,
    Path((org, id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    use crate::github::GhError;
    if state.github.app().is_none() {
        return Err(AppError::BadRequest(
            "GitHub App is not configured on this ShipGate server",
        ));
    }
    let uid = user.user_id;
    let project = tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            let role = assert_member(c, org).await?;
            if role == "member" {
                return Err(AppError::NotFound);
            }
            q::get(c, org, id).await?.ok_or(AppError::NotFound)
        })
    })
    .await?;
    let repo = project.repo_full_name.clone().ok_or(AppError::BadRequest(
        "add a GitHub repository to this project first",
    ))?;
    let token = user_github_token(&state, uid).await?;
    // The caller must be able to push to the repository themselves: linking
    // lets ShipGate open PRs there, so it must not exceed the user's rights.
    match state.github.user_can_push(token.expose(), &repo).await {
        Ok(true) => {}
        Ok(false) | Err(GhError::NoAccess) => {
            return Err(AppError::BadRequest(
                "your GitHub account needs write access to this repository",
            ))
        }
        Err(GhError::Reauth) => return Err(AppError::Conflict("github_sign_in_required")),
        Err(GhError::Moved) => {
            return Err(AppError::BadRequest(
                "this repository was renamed on GitHub; update the project's repository",
            ))
        }
        Err(e) => return Err(AppError::Internal(anyhow::anyhow!("github: {e}"))),
    }
    let installation = match state.github.repo_installation(&repo).await {
        Ok(Some(i)) => i,
        Ok(None) => return Err(AppError::Conflict("github_app_not_installed")),
        Err(e) => return Err(AppError::Internal(anyhow::anyhow!("github: {e}"))),
    };
    let project = tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            if !q::link_github(c, org, id, installation, uid).await? {
                return Err(AppError::NotFound);
            }
            audit::record(
                c,
                Some(org),
                Some(uid),
                "project.github_linked",
                Some("project"),
                Some(id),
                json!({ "installation_id": installation }),
            )
            .await?;
            q::get(c, org, id).await?.ok_or(AppError::NotFound)
        })
    })
    .await?;
    let github = github_json(&state, &project);
    Ok(Json(json!({ "project": project, "github": github })))
}

pub async fn unlink_github(
    State(state): State<AppState>,
    user: AuthUser,
    Path((org, id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let uid = user.user_id;
    let project = tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            let role = assert_member(c, org).await?;
            if role == "member" || !q::unlink_github(c, org, id).await? {
                return Err(AppError::NotFound);
            }
            audit::record(
                c,
                Some(org),
                Some(uid),
                "project.github_unlinked",
                Some("project"),
                Some(id),
                json!({}),
            )
            .await?;
            q::get(c, org, id).await?.ok_or(AppError::NotFound)
        })
    })
    .await?;
    let github = github_json(&state, &project);
    Ok(Json(json!({ "project": project, "github": github })))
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
