//! Billing, webhooks and the CI Ship-Gate switch.
//!
//! * `POST /api/v1/billing/checkout`                         hosted checkout URL (owner/admin)
//! * `GET  /api/v1/orgs/{org_id}/billing`                    plan, entitlements, providers
//! * `PUT  /api/v1/orgs/{org_id}/projects/{id}/ci-gate`      turn the PR check on/off (owner/admin)
//! * `POST /api/v1/webhooks/stripe`    `Stripe-Signature` (HMAC-SHA256, 5-minute window)
//! * `POST /api/v1/webhooks/razorpay`  `X-Razorpay-Signature` (HMAC-SHA256)
//! * `POST /api/v1/webhooks/github`    `X-Hub-Signature-256` (HMAC-SHA256)
//!
//! Webhooks are idempotent through `webhook_events` (unique provider event
//! id). An entitlement is only ever written from what the provider's API
//! confirms when re-read with our secret key (see `crate::billing`).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use validator::Validate;

use crate::billing::{signature, BillingError, BillingProvider, CheckoutRequest, Sku};
use crate::db::queries::{audit, billing as q, orgs, projects};
use crate::db::{tenant_tx, TenantCtx};
use crate::engine::cigate::{self, GateJob};
use crate::engine::workspace::{valid_repo, valid_sha};
use crate::error::{AppError, ValidatedJson};
use crate::middleware::auth::AuthUser;
use crate::state::AppState;

fn validate_provider(p: &str) -> Result<(), validator::ValidationError> {
    if matches!(p, "stripe" | "razorpay") {
        Ok(())
    } else {
        Err(validator::ValidationError::new("provider"))
    }
}

fn validate_sku(s: &str) -> Result<(), validator::ValidationError> {
    Sku::parse(s)
        .map(|_| ())
        .ok_or_else(|| validator::ValidationError::new("sku"))
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct CheckoutBody {
    pub org_id: Uuid,
    #[validate(custom(function = "validate_provider"))]
    pub provider: String,
    #[validate(custom(function = "validate_sku"))]
    pub sku: String,
    pub project_id: Option<Uuid>,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct CiGateBody {
    pub enabled: bool,
}

async fn admin_role(c: &mut sqlx::PgConnection, org: Uuid) -> Result<(), AppError> {
    match orgs::member_role(c, org).await?.as_deref() {
        Some("owner") | Some("admin") => Ok(()),
        _ => Err(AppError::NotFound),
    }
}

fn idempotency_key(user: Uuid, b: &CheckoutBody) -> String {
    // Same user, org, item and provider within 10 minutes = same session.
    let bucket = time::OffsetDateTime::now_utc().unix_timestamp() / 600;
    let mut h = Sha256::new();
    h.update(format!(
        "{user}|{}|{}|{}|{:?}|{bucket}",
        b.org_id, b.provider, b.sku, b.project_id
    ));
    crate::crypto::hex(&h.finalize())[..40].to_string()
}

fn map_billing(e: BillingError) -> AppError {
    match e {
        BillingError::Rejected(_) | BillingError::Unavailable(_) => {
            tracing::warn!(error = %e, "checkout could not be created");
            AppError::ServiceUnavailable
        }
        other => AppError::Internal(anyhow::anyhow!("billing: {other}")),
    }
}

pub async fn checkout(
    State(state): State<AppState>,
    user: AuthUser,
    ValidatedJson(body): ValidatedJson<CheckoutBody>,
) -> Result<impl IntoResponse, AppError> {
    let sku = Sku::parse(&body.sku).ok_or(AppError::BadRequest("unknown sku"))?;
    if sku.is_subscription() == body.project_id.is_some() {
        return Err(AppError::BadRequest(
            "the Audit Pass needs a project_id; subscriptions cover the whole workspace",
        ));
    }
    let (org, project, provider) = (body.org_id, body.project_id, body.provider.clone());
    let uid = user.user_id;
    let customer = tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            admin_role(c, org).await?;
            if let Some(p) = project {
                projects::get(c, org, p).await?.ok_or(AppError::NotFound)?;
            }
            audit::record(
                c,
                Some(org),
                Some(uid),
                "billing.checkout_started",
                Some("organization"),
                Some(org),
                json!({ "provider": provider, "sku": sku.as_str(), "project_id": project }),
            )
            .await?;
            Ok(q::customer_id(c, org, &provider).await?)
        })
    })
    .await?;
    let base = state.cfg.frontend_url.clone();
    let back = |status: &str| {
        let mut u = base.join("billing").unwrap_or_else(|_| base.clone());
        u.query_pairs_mut()
            .append_pair("checkout", status)
            .append_pair("provider", &body.provider);
        u.to_string()
    };
    let req = CheckoutRequest {
        org_id: org,
        project_id: project,
        sku,
        customer_id: customer,
        customer_email: None,
        success_url: back("success"),
        cancel_url: back("cancelled"),
        idempotency_key: idempotency_key(uid, &body),
    };
    let link = match body.provider.as_str() {
        "stripe" => match &state.billing.stripe {
            Some(p) => p.checkout(&req).await.map_err(map_billing)?,
            None => {
                return Err(AppError::BadRequest(
                    "Stripe is not configured on this ShipGate server",
                ))
            }
        },
        _ => match &state.billing.razorpay {
            Some(p) => p.checkout(&req).await.map_err(map_billing)?,
            None => {
                return Err(AppError::BadRequest(
                    "Razorpay is not configured on this ShipGate server",
                ))
            }
        },
    };
    Ok(Json(json!({ "url": link.url })))
}

pub async fn status(
    State(state): State<AppState>,
    user: AuthUser,
    Path(org): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let (tier, rows, role) = tenant_tx(&state.db, TenantCtx::org(user.user_id, org), move |c| {
        Box::pin(async move {
            let role = orgs::member_role(c, org).await?.ok_or(AppError::NotFound)?;
            Ok((
                q::effective_tier(c, org).await?,
                q::list(c, org).await?,
                role,
            ))
        })
    })
    .await?;
    Ok(Json(json!({
        "tier": tier,
        "role": role,
        "entitlements": rows,
        "providers": {
            "stripe": state.billing.stripe.is_some(),
            "razorpay": state.billing.razorpay.is_some(),
        },
        "ci_gate_available": state.github.app().is_some(),
    })))
}

pub async fn set_ci_gate(
    State(state): State<AppState>,
    user: AuthUser,
    Path((org, id)): Path<(Uuid, Uuid)>,
    ValidatedJson(body): ValidatedJson<CiGateBody>,
) -> Result<impl IntoResponse, AppError> {
    let uid = user.user_id;
    let enabled = body.enabled;
    let project = tenant_tx(&state.db, TenantCtx::org(uid, org), move |c| {
        Box::pin(async move {
            admin_role(c, org).await?;
            let p = projects::get(c, org, id).await?.ok_or(AppError::NotFound)?;
            if enabled {
                if p.github_installation_id.is_none() {
                    return Err(AppError::BadRequest(
                        "link this project to the GitHub App first",
                    ));
                }
                if q::covering_kind(c, org, Some(id)).await?.is_none() {
                    return Err(AppError::PaymentRequired("plan_required_ci"));
                }
            }
            q::set_ci_gate(c, org, id, enabled, uid).await?;
            audit::record(
                c,
                Some(org),
                Some(uid),
                if enabled {
                    "project.ci_gate_enabled"
                } else {
                    "project.ci_gate_disabled"
                },
                Some("project"),
                Some(id),
                json!({}),
            )
            .await?;
            projects::get(c, org, id).await?.ok_or(AppError::NotFound)
        })
    })
    .await?;
    Ok(Json(json!({ "ci_gate_enabled": project.ci_gate_enabled })))
}

// ------------------------------------------------------------------ webhooks

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn body_hash(body: &[u8]) -> String {
    crate::crypto::hex(&Sha256::digest(body))
}

async fn billing_webhook<P: BillingProvider>(
    state: &AppState,
    provider: &P,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<(StatusCode, Json<Value>), AppError> {
    let event = match provider.verify_webhook(headers, body, now()) {
        Ok(e) => e,
        Err(BillingError::Signature(e)) => {
            tracing::warn!(provider = provider.name(), error = %e, "rejected unsigned or forged webhook");
            return Err(AppError::BadRequest("invalid_signature"));
        }
        Err(_) => return Err(AppError::BadRequest("invalid_event")),
    };
    {
        let mut c = state.db.acquire().await?;
        if q::webhook_seen(&mut c, &event.id).await? {
            return Ok((
                StatusCode::OK,
                Json(json!({ "received": true, "duplicate": true })),
            ));
        }
    }
    let change = match provider.resolve(&event).await {
        Ok(c) => c,
        Err(BillingError::Unavailable(_)) | Err(BillingError::Rejected(_)) => {
            // Not recorded: the provider retries and we re-read then.
            tracing::warn!(provider = provider.name(), kind = %event.kind, "could not confirm webhook with the provider; asking for a retry");
            return Err(AppError::ServiceUnavailable);
        }
        Err(e) => {
            // Signed but not ours (e.g. another product on the same account).
            tracing::info!(provider = provider.name(), kind = %event.kind, error = %e, "webhook grants nothing");
            None
        }
    };
    let name = provider.name();
    let mut tx = state.db.begin().await?;
    if !q::record_webhook(&mut tx, name, &event.id, &body_hash(body)).await? {
        return Ok((
            StatusCode::OK,
            Json(json!({ "received": true, "duplicate": true })),
        ));
    }
    if let Some(c) = &change {
        let tier = q::apply_entitlement(&mut tx, name, c).await?;
        audit::record(
            &mut tx,
            None,
            None,
            "billing.entitlement_applied",
            Some("organization"),
            Some(c.org_id),
            json!({
                "provider": name, "event": event.kind, "kind": c.sku.kind(),
                "project_id": c.project_id, "active": c.active, "plan_tier": tier,
            }),
        )
        .await?;
        tracing::info!(provider = name, kind = %event.kind, org = %c.org_id, active = c.active, "entitlement applied");
    }
    tx.commit().await?;
    Ok((StatusCode::OK, Json(json!({ "received": true }))))
}

pub async fn stripe_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let Some(p) = &state.billing.stripe else {
        return Err(AppError::NotFound);
    };
    billing_webhook(&state, p, &headers, &body).await
}

pub async fn razorpay_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let Some(p) = &state.billing.razorpay else {
        return Err(AppError::NotFound);
    };
    billing_webhook(&state, p, &headers, &body).await
}

const GATE_ACTIONS: &[&str] = &["opened", "synchronize", "reopened", "ready_for_review"];

pub async fn github_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let Some(app) = state.github.app() else {
        return Err(AppError::NotFound);
    };
    let sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if let Err(e) = signature::verify_github(sig, &body, app.webhook_secret.expose()) {
        tracing::warn!(error = %e, "rejected unsigned or forged GitHub webhook");
        return Err(AppError::BadRequest("invalid_signature"));
    }
    let event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let delivery = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .filter(|d| {
            (8..=64).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        })
        .ok_or(AppError::BadRequest("invalid_event"))?;
    if event != "pull_request" {
        return Ok((
            StatusCode::OK,
            Json(json!({ "received": true, "ignored": event })),
        ));
    }
    let v: Value =
        serde_json::from_slice(&body).map_err(|_| AppError::BadRequest("invalid_event"))?;
    let action = v["action"].as_str().unwrap_or_default();
    if !GATE_ACTIONS.contains(&action) {
        return Ok((
            StatusCode::OK,
            Json(json!({ "received": true, "ignored": action })),
        ));
    }
    let installation = v["installation"]["id"]
        .as_i64()
        .ok_or(AppError::BadRequest("invalid_event"))?;
    let repo = v["repository"]["full_name"]
        .as_str()
        .filter(|r| valid_repo(r))
        .ok_or(AppError::BadRequest("invalid_event"))?
        .to_string();
    let pr = &v["pull_request"];
    let number = pr["number"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(AppError::BadRequest("invalid_event"))?;
    let head = pr["head"]["sha"]
        .as_str()
        .filter(|s| valid_sha(s) && s.len() == 40);
    let base = pr["base"]["sha"]
        .as_str()
        .filter(|s| valid_sha(s) && s.len() == 40);
    let (Some(head), Some(base)) = (head, base) else {
        return Err(AppError::BadRequest("invalid_event"));
    };

    let event_id = format!("gh:{delivery}");
    let mut c = state.db.acquire().await?;
    // Claim the delivery first, so two concurrent redeliveries can never
    // both enqueue a gate run.
    if !q::record_webhook(&mut c, "github", &event_id, &body_hash(&body)).await? {
        return Ok((
            StatusCode::OK,
            Json(json!({ "received": true, "duplicate": true })),
        ));
    }
    let routes = q::ci_gate_route(&mut c, installation, &repo).await?;
    let mut redis = state.redis.clone();
    for r in &routes {
        cigate::enqueue(
            &mut redis,
            &GateJob {
                project_id: r.project_id,
                org_id: r.org_id,
                acting_user: r.acting_user,
                installation_id: installation,
                repo: repo.clone(),
                pr_number: number,
                head_sha: head.to_string(),
                base_sha: base.to_string(),
                enqueued_at: now(),
            },
        )
        .await?;
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "received": true, "gated_projects": routes.len() })),
    ))
}
