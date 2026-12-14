//! Signed Pre-Flight Security Certificates.
//!
//! * `GET /api/v1/scans/{id}/certificate.pdf`  issue (or reuse) and download; org members
//! * `GET /api/v1/certificates/{id}`           public verification of an issued certificate
//!
//! A certificate is an immutable signed snapshot: re-verifying a check later
//! issues a new certificate for the new content and leaves old ones valid for
//! what they said at the time.

use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use uuid::Uuid;

use crate::certificate::{self, Payload, Render};
use crate::db::queries::{audit, billing, certificates as q, scans};
use crate::db::tenant_tx;
use crate::error::AppError;
use crate::middleware::auth::AuthUser;
use crate::middleware::ssrf_guard;
use crate::pdf::{self, Image};
use crate::routes::scans::access;
use crate::state::AppState;

const MAX_LOGO_BYTES: usize = 512 * 1024;

pub async fn certificate_pdf(
    State(state): State<AppState>,
    user: AuthUser,
    Path(scan_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let ctx = access(&state, scan_id, &headers).await?;
    let org = ctx.org_id.ok_or(AppError::NotFound)?;
    if ctx.user_id != Some(user.user_id) {
        return Err(AppError::NotFound);
    }
    let uid = user.user_id;
    let signer = state.signer.clone();
    let (payload, issued, sig, sha, branding) = tenant_tx(&state.db, ctx, move |c| {
        Box::pin(async move {
            let scan = scans::get(c, scan_id).await?.ok_or(AppError::NotFound)?;
            if scan.status != "completed" {
                return Err(AppError::Conflict("scan_not_completed"));
            }
            let (Some(score), Some(grade), Some(done)) =
                (scan.score, scan.grade.clone(), scan.completed_at)
            else {
                return Err(AppError::Conflict("scan_not_completed"));
            };
            let verdicts = q::verdicts(c, scan_id).await?;
            let project = match scan.project_id {
                Some(p) => q::project_name(c, p).await?,
                None => None,
            };
            let mut branding = q::branding(c, org).await?.ok_or(AppError::NotFound)?;
            // White-label follows a live Agency subscription, not the cached
            // column, so a lapsed plan stops branding immediately.
            branding.plan_tier = billing::effective_tier(c, org).await?;
            let issuer = agency_brand(&branding).unwrap_or_else(|| "ShipGate".into());
            let (checks, n) = certificate::summarize(&verdicts);
            let payload = Payload {
                v: 1,
                kind: "shipgate.preflight.certificate".into(),
                scan_id,
                issuer,
                project,
                target_repo: scan.target_repo,
                target_url: scan.target_url,
                commit_sha: scan.commit_sha,
                score,
                grade,
                launch_blocked: scan.launch_blocked,
                verdict: if scan.launch_blocked {
                    "LAUNCH BLOCKED".into()
                } else {
                    "CLEARED FOR LAUNCH".into()
                },
                critical: n[0],
                high: n[1],
                medium: n[2],
                low: n[3],
                checks,
                completed_at: certificate::rfc3339(done),
            };
            let canonical = payload.canonical();
            let sha = certificate::sha256_hex(&canonical);
            let sig = signer.sign(&canonical);
            let issued = match q::existing(c, scan_id, &sha).await? {
                Some(i) => i,
                None => {
                    let value =
                        serde_json::to_value(&payload).map_err(|e| AppError::Internal(e.into()))?;
                    let i = q::insert(
                        c,
                        Uuid::new_v4(),
                        scan_id,
                        org,
                        &value,
                        &sha,
                        &sig,
                        &signer.key_id,
                        uid,
                    )
                    .await?;
                    audit::record(
                        c,
                        Some(org),
                        Some(uid),
                        "certificate.issued",
                        Some("certificate"),
                        Some(i.id),
                        json!({ "scan_id": scan_id, "grade": payload.grade }),
                    )
                    .await?;
                    i
                }
            };
            Ok((payload, issued, sig, sha, branding))
        })
    })
    .await?;

    let white_label = agency_brand(&branding).is_some();
    let logo = match (&branding.agency_logo_url, white_label) {
        (Some(url), true) => fetch_logo(&state, url).await,
        _ => None,
    };
    let mut verify = state.cfg.frontend_url.clone();
    verify.set_path(&format!("/verify/{}", issued.id));
    let bytes = certificate::render_pdf(Render {
        payload: &payload,
        certificate_id: issued.id,
        issued_at: issued.issued_at,
        signature: &sig,
        key_id: &state.signer.key_id,
        payload_sha256: &sha,
        verify_url: verify.as_str(),
        brand: &payload.issuer,
        white_label,
        logo,
    });
    let short: String = scan_id.simple().to_string().chars().take(8).collect();
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&format!(
        "attachment; filename=\"shipgate-certificate-{short}.pdf\""
    )) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

/// The Agency brand name, only while the org is on the Agency plan.
fn agency_brand(b: &q::Branding) -> Option<String> {
    (b.plan_tier == "agency")
        .then(|| b.agency_brand_name.clone())
        .flatten()
        .filter(|n| !n.trim().is_empty())
}

/// Best effort: a PNG logo from a vetted public https URL, size-capped. Any
/// failure just leaves the logo out.
async fn fetch_logo(state: &AppState, url: &str) -> Option<Image> {
    let target = ssrf_guard::resolve_public_target_with(url, &state.cfg.sandbox.ssrf_dev_allow)
        .await
        .ok()?;
    if target.url.scheme() != "https" && state.cfg.app_env.is_production() {
        return None;
    }
    let client = ssrf_guard::pinned_client(&target).ok()?;
    let mut resp = tokio::time::timeout(
        Duration::from_secs(8),
        client.get(target.url.clone()).send(),
    )
    .await
    .ok()?
    .ok()?;
    if !resp.status().is_success()
        || resp
            .content_length()
            .is_some_and(|l| l as usize > MAX_LOGO_BYTES)
    {
        return None;
    }
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_LOGO_BYTES {
            return None;
        }
    }
    pdf::decode_png(&buf)
}

pub async fn verify(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let mut conn = state.db.acquire().await?;
    let c = q::public(&mut conn, id).await?.ok_or(AppError::NotFound)?;
    let payload: Payload =
        serde_json::from_value(c.payload.clone()).map_err(|e| AppError::Internal(e.into()))?;
    let canonical = payload.canonical();
    let valid = certificate::sha256_hex(&canonical) == c.payload_sha256
        && c.key_id == state.signer.key_id
        && state.signer.verify(&canonical, &c.signature);
    Ok(Json(json!({
        "certificate_id": id,
        "valid": valid,
        "payload": payload,
        "payload_sha256": c.payload_sha256,
        "signature": c.signature,
        "key_id": c.key_id,
        "public_key": state.signer.public_key_b64(),
        "algorithm": "Ed25519",
        "issued_at": certificate::rfc3339(c.issued_at),
    })))
}
