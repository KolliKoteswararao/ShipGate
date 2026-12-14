//! Scan endpoints.
//!
//! * `POST /api/v1/scans/guest`                     anonymous preview scan (3/hour/IP)
//! * `POST /api/v1/scans`                           tenant scan (org member)
//! * `GET  /api/v1/scans/{id}`                      scan + findings
//! * `GET  /api/v1/scans/{id}/stream`               SSE: replay + live events
//! * `POST /api/v1/scans/{id}/reverify/{check_key}` re-run one check (tenant)
//!
//! Access: a guest scan's unguessable id is its capability (RLS matches it via
//! `app.current_scan_id`); a tenant scan needs a session whose user is a member
//! of the scan's org. Anything else is a 404, never a 403, so scan ids cannot
//! be probed.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::Json;
use axum_extra::extract::CookieJar;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

use crate::db::queries::{orgs, scans as q, sessions};
use crate::db::{tenant_tx, TenantCtx};
use crate::engine::events::{read_after, valid_stream_id};
use crate::engine::orchestrator::AuthSimConfig;
use crate::engine::queue::{self, Job};
use crate::engine::types::CheckKey;
use crate::engine::workspace::valid_repo;
use crate::error::{AppError, ValidatedJson};
use crate::middleware::auth::{AuthUser, ACCESS_COOKIE};
use crate::middleware::{client_ip_from, ssrf_guard};
use crate::state::AppState;

const STREAM_MAX: Duration = Duration::from_secs(20 * 60);
const STREAM_POLL: Duration = Duration::from_millis(400);

fn validate_repo(r: &str) -> Result<(), validator::ValidationError> {
    if valid_repo(r) {
        Ok(())
    } else {
        Err(validator::ValidationError::new("repo"))
    }
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct GuestScanRequest {
    #[validate(length(min = 8, max = 2048))]
    pub target_url: Option<String>,
    /// Public GitHub repository, `owner/name`.
    #[validate(length(min = 3, max = 201), custom(function = "validate_repo"))]
    pub repo: Option<String>,
    #[validate(nested)]
    pub auth: Option<AuthSimConfig>,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct TenantScanRequest {
    pub org_id: Uuid,
    pub project_id: Option<Uuid>,
    #[validate(length(min = 8, max = 2048))]
    pub target_url: Option<String>,
    #[validate(length(min = 3, max = 201), custom(function = "validate_repo"))]
    pub repo: Option<String>,
    #[validate(nested)]
    pub auth: Option<AuthSimConfig>,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct ReverifyRequest {
    #[validate(nested)]
    pub auth: Option<AuthSimConfig>,
}

#[derive(Debug, Deserialize)]
pub struct StreamQuery {
    /// Resume after this stream entry id. EventSource cannot set
    /// `Last-Event-ID` on a fresh connection, e.g. after a re-verify.
    pub after: Option<String>,
}

#[derive(Serialize)]
struct Accepted {
    scan_id: Uuid,
    status: &'static str,
    stream_url: String,
}

/// SSRF-vets the URL (DNS resolved, every address public) and returns its
/// normalized form, which is what gets stored and scanned.
async fn vet_url(state: &AppState, raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(raw) = raw else { return Ok(None) };
    let t = ssrf_guard::resolve_public_target_with(raw.trim(), &state.cfg.sandbox.ssrf_dev_allow)
        .await
        .map_err(|_| AppError::BadRequest("target_url must be a public http(s) URL"))?;
    Ok(Some(t.url.to_string()))
}

async fn enqueue(
    state: &AppState,
    scan_id: Uuid,
    only: Option<CheckKey>,
    auth: Option<&AuthSimConfig>,
) -> Result<(), AppError> {
    let sealed_auth = auth
        .map(|a| queue::seal_auth(&state.cipher, scan_id, a))
        .transpose()
        .map_err(AppError::Internal)?;
    let job = Job {
        recovered: false,
        scan_id,
        only: only.map(|k| k.key().to_string()),
        sealed_auth,
        enqueued_at: time::OffsetDateTime::now_utc().unix_timestamp(),
    };
    let mut redis = state.redis.clone();
    queue::enqueue(&mut redis, &job).await?;
    Ok(())
}

fn accepted(scan_id: Uuid) -> (StatusCode, Json<Accepted>) {
    (
        StatusCode::ACCEPTED,
        Json(Accepted {
            scan_id,
            status: "queued",
            stream_url: format!("/api/v1/scans/{scan_id}/stream"),
        }),
    )
}

pub async fn create_guest(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<GuestScanRequest>,
) -> Result<impl IntoResponse, AppError> {
    if req.target_url.is_none() && req.repo.is_none() {
        return Err(AppError::BadRequest("provide target_url and/or repo"));
    }
    let url = vet_url(&state, req.target_url.as_deref()).await?;
    let ip = client_ip_from(&headers, Some(peer), state.cfg.trust_proxy_headers)
        .map(|ip| state.keys.hash_ip(&ip.to_string()))
        .unwrap_or_else(|| "unknown".into());
    let scan_id = Uuid::new_v4();
    let repo = req.repo.clone();
    tenant_tx(&state.db, TenantCtx::guest_scan(scan_id), move |c| {
        Box::pin(async move {
            q::insert_guest(c, scan_id, url.as_deref(), repo.as_deref(), &ip).await?;
            Ok(())
        })
    })
    .await?;
    enqueue(&state, scan_id, None, req.auth.as_ref()).await?;
    tracing::info!(%scan_id, "guest scan queued");
    Ok(accepted(scan_id))
}

pub async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    ValidatedJson(req): ValidatedJson<TenantScanRequest>,
) -> Result<impl IntoResponse, AppError> {
    if req.target_url.is_none() && req.repo.is_none() {
        return Err(AppError::BadRequest("provide target_url and/or repo"));
    }
    let url = vet_url(&state, req.target_url.as_deref()).await?;
    let scan_id = Uuid::new_v4();
    let (org, project, repo) = (req.org_id, req.project_id, req.repo.clone());
    tenant_tx(&state.db, TenantCtx::org(user.user_id, org), move |c| {
        Box::pin(async move {
            // Handler-level membership assertion; RLS enforces it again.
            if orgs::member_role(c, org).await?.is_none() {
                return Err(AppError::NotFound);
            }
            q::insert_tenant(c, scan_id, org, project, url.as_deref(), repo.as_deref()).await?;
            Ok(())
        })
    })
    .await?;
    enqueue(&state, scan_id, None, req.auth.as_ref()).await?;
    tracing::info!(%scan_id, org_id = %org, "tenant scan queued");
    Ok(accepted(scan_id))
}

/// The session user, if the request carries a valid, live access token.
pub(crate) async fn optional_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<Uuid>, AppError> {
    let jar = CookieJar::from_headers(headers);
    let Some(claims) = jar
        .get(ACCESS_COOKIE)
        .and_then(|c| state.keys.verify_access(c.value()))
    else {
        return Ok(None);
    };
    let mut conn = state.db.acquire().await?;
    Ok(
        sessions::active_session_role(&mut conn, claims.sid, claims.sub)
            .await?
            .map(|_| claims.sub),
    )
}

/// Resolves the tenant context allowed to read `scan_id`, or 404.
pub(crate) async fn access(
    state: &AppState,
    scan_id: Uuid,
    headers: &HeaderMap,
) -> Result<TenantCtx, AppError> {
    let mut conn = state.db.acquire().await?;
    if q::is_guest(&mut conn, scan_id).await? {
        return Ok(TenantCtx::guest_scan(scan_id));
    }
    drop(conn);
    let user = optional_user(state, headers)
        .await?
        .ok_or(AppError::NotFound)?;
    let org = tenant_tx(&state.db, TenantCtx::user(user), move |c| {
        Box::pin(async move { Ok(q::org_for_member(c, scan_id).await?) })
    })
    .await?
    .ok_or(AppError::NotFound)?;
    Ok(TenantCtx::org(user, org))
}

pub async fn get(
    State(state): State<AppState>,
    Path(scan_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let ctx = access(&state, scan_id, &headers).await?;
    let (scan, findings) = tenant_tx(&state.db, ctx, move |c| {
        Box::pin(async move {
            let scan = q::get(c, scan_id).await?.ok_or(AppError::NotFound)?;
            let findings = q::findings(c, scan_id).await?;
            Ok((scan, findings))
        })
    })
    .await?;
    Ok(Json(json!({ "scan": scan, "findings": findings })))
}

pub async fn reverify(
    State(state): State<AppState>,
    user: AuthUser,
    Path((scan_id, check_key)): Path<(Uuid, String)>,
    headers: HeaderMap,
    ValidatedJson(req): ValidatedJson<ReverifyRequest>,
) -> Result<impl IntoResponse, AppError> {
    let key = CheckKey::parse(&check_key)
        .filter(|k| *k != CheckKey::FullAudit)
        .ok_or(AppError::NotFound)?;
    let ctx = access(&state, scan_id, &headers).await?;
    // Re-verification is a tenant feature, and the caller must be that user.
    if ctx.org_id.is_none() || ctx.user_id != Some(user.user_id) {
        return Err(AppError::NotFound);
    }
    // Atomically completed -> queued, so the stream does not replay the old
    // verdict as final and two concurrent re-verifies cannot both start.
    let requeued = tenant_tx(&state.db, ctx, move |c| {
        Box::pin(async move {
            q::get(c, scan_id).await?.ok_or(AppError::NotFound)?;
            Ok(q::mark_requeued(c, scan_id).await?)
        })
    })
    .await?;
    if !requeued {
        return Err(AppError::Conflict("scan is still running"));
    }
    enqueue(&state, scan_id, Some(key), req.auth.as_ref()).await?;
    Ok(accepted(scan_id))
}

struct StreamState {
    redis: redis::aio::ConnectionManager,
    scan_id: Uuid,
    last_id: String,
    pending: VecDeque<(String, String)>,
    done: bool,
    started: Instant,
    synthetic: Option<String>,
}

fn is_terminal(json: &str) -> bool {
    json.contains("\"type\":\"scan_completed\"") || json.contains("\"type\":\"scan_failed\"")
}

pub async fn stream(
    State(state): State<AppState>,
    Path(scan_id): Path<Uuid>,
    Query(query): Query<StreamQuery>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let ctx = access(&state, scan_id, &headers).await?;
    let scan = tenant_tx(&state.db, ctx, move |c| {
        Box::pin(async move { q::get(c, scan_id).await?.ok_or(AppError::NotFound) })
    })
    .await?;
    let last_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .or(query.after.as_deref())
        .filter(|s| valid_stream_id(s))
        .unwrap_or("0")
        .to_string();
    // If the scan finished long ago its event stream may have expired; then
    // the stored result is sent as a final event.
    let synthetic = match scan.status.as_str() {
        "completed" => Some(
            json!({ "type": "scan_completed", "score": scan.score, "grade": scan.grade,
                    "launch_blocked": scan.launch_blocked, "replayed_from": "database" })
            .to_string(),
        ),
        "failed" => Some(
            json!({ "type": "scan_failed", "error": scan.error_code, "replayed_from": "database" })
                .to_string(),
        ),
        _ => None,
    };
    let init = StreamState {
        redis: state.redis.clone(),
        scan_id,
        last_id,
        pending: VecDeque::new(),
        done: false,
        started: Instant::now(),
        synthetic,
    };
    let events = stream::unfold(init, next_event);
    let sse = Sse::new(events).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)));
    Ok((
        [(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        )],
        sse,
    ))
}

async fn next_event(mut st: StreamState) -> Option<(Result<Event, Infallible>, StreamState)> {
    loop {
        if let Some((id, json)) = st.pending.pop_front() {
            if is_terminal(&json) {
                st.done = true;
                st.pending.clear();
            }
            let ev = Event::default().id(id).data(json);
            return Some((Ok(ev), st));
        }
        if st.done || st.started.elapsed() > STREAM_MAX {
            return None;
        }
        match read_after(&mut st.redis, st.scan_id, &st.last_id).await {
            Ok(batch) if !batch.is_empty() => {
                if let Some((id, _)) = batch.last() {
                    st.last_id = id.clone();
                }
                st.pending.extend(batch);
                continue;
            }
            Ok(_) => {
                if let Some(json) = st.synthetic.take() {
                    st.done = true;
                    return Some((Ok(Event::default().data(json)), st));
                }
            }
            Err(e) => {
                tracing::warn!(scan_id = %st.scan_id, error = %e, "event stream read failed");
            }
        }
        tokio::time::sleep(STREAM_POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_requests_reject_unknown_fields_and_bad_repos() {
        assert!(
            serde_json::from_str::<GuestScanRequest>(r#"{"repo":"a/b","admin":true}"#).is_err()
        );
        let r: GuestScanRequest = serde_json::from_str(r#"{"repo":"../../etc/passwd"}"#).unwrap();
        assert!(r.validate().is_err());
        let ok: GuestScanRequest =
            serde_json::from_str(r#"{"repo":"vercel/next.js","target_url":"https://example.com"}"#)
                .unwrap();
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn terminal_events_end_the_stream() {
        assert!(is_terminal(r#"{"type":"scan_completed","score":10}"#));
        assert!(is_terminal(r#"{"type":"scan_failed","error":"x"}"#));
        assert!(!is_terminal(r#"{"type":"check_completed"}"#));
    }
}
