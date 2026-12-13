//! Finding endpoints: AI fix and GitHub fix PR (tenant scans only).
//!
//! * `GET  /api/v1/findings/{id}`               fix + PR state (the drawer polls it)
//! * `POST /api/v1/findings/{id}/generate-fix`  queue an AI fix (202)
//! * `POST /api/v1/findings/{id}/open-pr`       queue a fix PR (202)
//!
//! The work runs in the worker; these handlers only check access and state
//! and enqueue. A finding outside the caller's orgs is a 404, as everywhere.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde_json::json;
use uuid::Uuid;

use crate::db::queries::{audit, billing, fixes as q, orgs};
use crate::db::{tenant_tx, TenantCtx};
use crate::engine::autofix;
use crate::engine::fixjobs::{self, FixJob, FixKind};
use crate::engine::types::CheckKey;
use crate::error::AppError;
use crate::middleware::auth::AuthUser;
use crate::state::AppState;

/// The tenant context for a finding the user may see, or 404.
async fn ctx_for(state: &AppState, user: Uuid, id: Uuid) -> Result<TenantCtx, AppError> {
    let (_scan, org) = tenant_tx(&state.db, TenantCtx::user(user), move |c| {
        Box::pin(async move { Ok(q::route_for_member(c, id).await?) })
    })
    .await?
    .ok_or(AppError::NotFound)?;
    Ok(TenantCtx::org(user, org))
}

pub async fn get(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let ctx = ctx_for(&state, user.user_id, id).await?;
    let view = tenant_tx(&state.db, ctx, move |c| {
        Box::pin(async move { q::view(c, id).await?.ok_or(AppError::NotFound) })
    })
    .await?;
    Ok(Json(json!({ "finding": view })))
}

async fn enqueue(state: &AppState, job: &FixJob) -> Result<(), AppError> {
    let mut redis = state.redis.clone();
    fixjobs::enqueue(&mut redis, job).await?;
    Ok(())
}

pub async fn generate_fix(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let ctx = ctx_for(&state, user.user_id, id).await?;
    let org = ctx.org_id.ok_or(AppError::NotFound)?;
    let uid = user.user_id;
    let view = tenant_tx(&state.db, ctx, move |c| {
        Box::pin(async move {
            let t = q::target(c, id).await?.ok_or(AppError::NotFound)?;
            let check = CheckKey::parse(&t.check_key).ok_or(AppError::NotFound)?;
            if t.target_repo.is_none() {
                return Err(AppError::BadRequest(
                    "AI fixes need a repository; this scan only checked a live URL",
                ));
            }
            if !autofix::fixable(check) || !matches!(t.status.as_str(), "fail" | "warn") {
                return Err(AppError::BadRequest("this finding has nothing to fix"));
            }
            // ShipGate's own AI key is a paid feature; a workspace key is free.
            let own_key = orgs::settings(c, org)
                .await?
                .is_some_and(|s| s.ai_key_configured);
            if !own_key
                && billing::covering_kind(c, org, t.project_id)
                    .await?
                    .is_none()
            {
                return Err(AppError::PaymentRequired("plan_required_ai"));
            }
            if !q::queue_fix(c, id, uid).await? {
                return Err(AppError::Conflict(
                    "a fix for this finding is already in progress",
                ));
            }
            audit::record(
                c,
                Some(org),
                Some(uid),
                "finding.fix_requested",
                Some("scan_finding"),
                Some(id),
                json!({ "check_key": t.check_key }),
            )
            .await?;
            Ok(q::view(c, id).await?)
        })
    })
    .await?;
    enqueue(
        &state,
        &FixJob {
            kind: FixKind::Generate,
            finding_id: id,
            org_id: org,
            user_id: uid,
            enqueued_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        },
    )
    .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "finding": view }))))
}

pub async fn open_pr(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    if state.github.app().is_none() {
        return Err(AppError::BadRequest(
            "GitHub App is not configured on this ShipGate server",
        ));
    }
    let ctx = ctx_for(&state, user.user_id, id).await?;
    let org = ctx.org_id.ok_or(AppError::NotFound)?;
    let uid = user.user_id;
    let view = tenant_tx(&state.db, ctx, move |c| {
        Box::pin(async move {
            let v = q::view(c, id).await?.ok_or(AppError::NotFound)?;
            let project = q::target(c, id).await?.and_then(|t| t.project_id);
            if billing::covering_kind(c, org, project).await?.is_none() {
                return Err(AppError::PaymentRequired("plan_required_pr"));
            }
            if !v.github_linked {
                return Err(AppError::BadRequest(
                    "link this project's repository to the ShipGate GitHub App first",
                ));
            }
            if !(v.ai_diff_valid && v.fix_state.as_deref() == Some("ready")) {
                return Err(AppError::BadRequest(
                    "generate a fix that passes git apply --check first",
                ));
            }
            if !q::queue_pr(c, id, uid).await? {
                return Err(AppError::Conflict(
                    "a pull request for this fix is already in progress",
                ));
            }
            audit::record(
                c,
                Some(org),
                Some(uid),
                "finding.pr_requested",
                Some("scan_finding"),
                Some(id),
                json!({ "check_key": v.check_key }),
            )
            .await?;
            Ok(q::view(c, id).await?)
        })
    })
    .await?;
    enqueue(
        &state,
        &FixJob {
            kind: FixKind::OpenPr,
            finding_id: id,
            org_id: org,
            user_id: uid,
            enqueued_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        },
    )
    .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "finding": view }))))
}
