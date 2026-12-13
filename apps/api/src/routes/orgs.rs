//! Org settings: the org's own AI key (BYOK) and Agency white-label branding.
//!
//! * `GET    /api/v1/orgs/{org_id}/settings`   any member (the key is never returned)
//! * `PUT    /api/v1/orgs/{org_id}/ai-key`     owner/admin; stored AES-256-GCM sealed
//! * `DELETE /api/v1/orgs/{org_id}/ai-key`     owner/admin
//! * `PUT    /api/v1/orgs/{org_id}/branding`   owner/admin; shown on certificates
//!   only while the org is on the Agency plan

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

use crate::db::queries::{audit, billing, orgs, users};
use crate::db::{tenant_tx, TenantCtx};
use crate::engine::fixjobs::byok_aad;
use crate::error::{AppError, ValidatedJson};
use crate::middleware::auth::AuthUser;
use crate::middleware::ssrf_guard;
use crate::state::AppState;

fn validate_ai_key(k: &str) -> Result<(), validator::ValidationError> {
    if k.starts_with("sk-ant-") && k.chars().all(|c| c.is_ascii_graphic()) {
        Ok(())
    } else {
        Err(validator::ValidationError::new("api_key"))
    }
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct AiKeyRequest {
    #[validate(length(min = 20, max = 300), custom(function = "validate_ai_key"))]
    pub api_key: String,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct BrandingRequest {
    #[validate(length(min = 1, max = 120))]
    pub brand_name: Option<String>,
    #[validate(length(min = 12, max = 2048))]
    pub logo_url: Option<String>,
}

async fn admin_ctx(c: &mut sqlx::PgConnection, org: Uuid) -> Result<(), AppError> {
    match orgs::member_role(c, org).await? {
        Some(r) if r == "owner" || r == "admin" => Ok(()),
        _ => Err(AppError::NotFound),
    }
}

pub async fn settings(
    State(state): State<AppState>,
    user: AuthUser,
    Path(org): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let uid = user.user_id;
    let (s, role, account_connected) = tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            let role = orgs::member_role(c, org).await?.ok_or(AppError::NotFound)?;
            let s = orgs::settings(c, org).await?.ok_or(AppError::NotFound)?;
            // The caller's own GitHub sign-in (user-scoped, not tenant data).
            let account_connected = users::github_token(c, uid).await?.is_some();
            let mut s = s;
            s.plan_tier = billing::effective_tier(c, org).await?;
            Ok((s, role, account_connected))
        })
    })
    .await?;
    Ok(Json(json!({
        "settings": s,
        "role": role,
        "ai": {
            "org_key": s.ai_key_configured,
            "server_key": state.cfg.anthropic_api_key.is_some(),
            "model": state.cfg.autofix_model,
        },
        "branding_active": s.plan_tier == "agency",
        "github": {
            "configured": state.github.app().is_some(),
            "install_url": state.github.install_url(),
            "account_connected": account_connected,
        },
    })))
}

pub async fn put_ai_key(
    State(state): State<AppState>,
    user: AuthUser,
    Path(org): Path<Uuid>,
    ValidatedJson(req): ValidatedJson<AiKeyRequest>,
) -> Result<impl IntoResponse, AppError> {
    let sealed = state
        .cipher
        .encrypt(req.api_key.as_bytes(), byok_aad(org).as_bytes())
        .map_err(|e| AppError::Internal(e.into()))?;
    let uid = user.user_id;
    tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            admin_ctx(c, org).await?;
            if !orgs::set_ai_key(c, org, Some((&sealed.ciphertext, &sealed.nonce))).await? {
                return Err(AppError::NotFound);
            }
            audit::record(
                c,
                Some(org),
                Some(uid),
                "org.ai_key_set",
                Some("organization"),
                Some(org),
                json!({}),
            )
            .await?;
            Ok(())
        })
    })
    .await?;
    Ok(Json(json!({ "ai_key_configured": true })))
}

pub async fn delete_ai_key(
    State(state): State<AppState>,
    user: AuthUser,
    Path(org): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let uid = user.user_id;
    tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            admin_ctx(c, org).await?;
            if !orgs::set_ai_key(c, org, None).await? {
                return Err(AppError::NotFound);
            }
            audit::record(
                c,
                Some(org),
                Some(uid),
                "org.ai_key_removed",
                Some("organization"),
                Some(org),
                json!({}),
            )
            .await?;
            Ok(())
        })
    })
    .await?;
    Ok(Json(json!({ "ai_key_configured": false })))
}

pub async fn put_branding(
    State(state): State<AppState>,
    user: AuthUser,
    Path(org): Path<Uuid>,
    ValidatedJson(req): ValidatedJson<BrandingRequest>,
) -> Result<impl IntoResponse, AppError> {
    let logo = match req.logo_url.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(u) => {
            // Shape check now (https, public host syntax); the address is
            // vetted again when the logo is actually fetched.
            let parsed = ssrf_guard::validate_url_shape(u)
                .map_err(|_| AppError::BadRequest("logo_url must be a public https URL"))?;
            if parsed.scheme() != "https" {
                return Err(AppError::BadRequest("logo_url must be a public https URL"));
            }
            Some(parsed.to_string())
        }
    };
    let name = req
        .brand_name
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    let uid = user.user_id;
    let s = tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            admin_ctx(c, org).await?;
            if !orgs::set_branding(c, org, name.as_deref(), logo.as_deref()).await? {
                return Err(AppError::NotFound);
            }
            audit::record(
                c,
                Some(org),
                Some(uid),
                "org.branding_updated",
                Some("organization"),
                Some(org),
                json!({}),
            )
            .await?;
            orgs::settings(c, org).await?.ok_or(AppError::NotFound)
        })
    })
    .await?;
    Ok(Json(json!({ "settings": s })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_keys_are_shape_checked_and_unknown_fields_rejected() {
        let ok: AiKeyRequest =
            serde_json::from_str(r#"{"api_key":"sk-ant-api03-abcdefghijklmnop"}"#).unwrap();
        assert!(ok.validate().is_ok());
        let bad: AiKeyRequest =
            serde_json::from_str(r#"{"api_key":"sk-live-abcdefghijklmnopqrs"}"#).unwrap();
        assert!(bad.validate().is_err());
        let spaced: AiKeyRequest =
            serde_json::from_str(r#"{"api_key":"sk-ant-abc defghijklmnopqrst"}"#).unwrap();
        assert!(spaced.validate().is_err());
        assert!(serde_json::from_str::<AiKeyRequest>(r#"{"api_key":"x","org":"y"}"#).is_err());
    }
}
