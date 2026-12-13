//! Role and ownership guards, including the hidden admin surface.
//!
//! The admin router answers **404** for every failure (wrong IP, no session,
//! not superadmin) so its existence cannot be probed.

use axum::extract::{FromRequestParts, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::db::queries::orgs;
use crate::error::AppError;
use crate::middleware::{auth::AuthUser, client_ip};
use crate::state::AppState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OrgRole {
    Member,
    Admin,
    Owner,
}

impl OrgRole {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "member" => Some(OrgRole::Member),
            "admin" => Some(OrgRole::Admin),
            "owner" => Some(OrgRole::Owner),
            _ => None,
        }
    }
}

/// Handler-level ownership assertion (complements RLS): the context user must
/// hold at least `min` in `org_id`. Non-members get 404, not 403, so org ids
/// cannot be enumerated.
pub async fn require_org_role(
    conn: &mut PgConnection,
    org_id: Uuid,
    min: OrgRole,
) -> Result<OrgRole, AppError> {
    let role = orgs::member_role(conn, org_id)
        .await?
        .and_then(|r| OrgRole::parse(&r))
        .ok_or(AppError::NotFound)?;
    if role < min {
        return Err(AppError::Forbidden);
    }
    Ok(role)
}

pub async fn admin_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();

    let ip_ok = client_ip(&parts, state.cfg.trust_proxy_headers).is_some_and(|ip| {
        state
            .cfg
            .admin_ip_allowlist
            .iter()
            .any(|net| net.contains(&ip))
    });
    if !ip_ok {
        return AppError::NotFound.into_response();
    }
    match AuthUser::from_request_parts(&mut parts, &state).await {
        Ok(user) if user.is_superadmin() => {
            tracing::info!(actor = %user.user_id, path = %parts.uri.path(), "admin access");
            next.run(Request::from_parts(parts, body)).await
        }
        _ => AppError::NotFound.into_response(),
    }
}
