//! Email/password (Argon2id) and GitHub OAuth (PKCE + signed state) auth.

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, SameSite};
use axum_extra::extract::CookieJar;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use validator::Validate;

use crate::db::queries::{audit, orgs, sessions, users};
use crate::db::{set_tenant_context, tenant_tx, TenantCtx};
use crate::error::{AppError, ValidatedJson};
use crate::middleware::auth::{
    clear_session_cookies, set_session_cookies, AuthUser, REFRESH_COOKIE,
};
use crate::password;
use crate::state::AppState;
use crate::tokens::{
    open_cookie, pkce_challenge, pkce_verifier, random_token, seal_cookie, REFRESH_TTL_SECS,
};

/// A rotated refresh token presented again within this window is treated as a
/// benign multi-tab race (401 without revocation) instead of theft.
const ROTATION_GRACE_SECS: i64 = 5;
const OAUTH_COOKIE: &str = "sg_oauth";
const OAUTH_COOKIE_PATH: &str = "/api/v1/auth/github";
const OAUTH_TTL_SECS: i64 = 600;

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct RegisterReq {
    #[validate(email, length(max = 254))]
    pub email: String,
    #[validate(length(min = 12, max = 128))]
    pub password: String,
    #[validate(length(min = 1, max = 120))]
    pub name: Option<String>,
}

#[derive(Debug, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct LoginReq {
    #[validate(email, length(max = 254))]
    pub email: String,
    #[validate(length(min = 1, max = 128))]
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct UserView {
    pub id: Uuid,
    pub email: String,
    pub name: Option<String>,
    pub email_verified: bool,
}

/// Request metadata stored with a session (hashed IP, truncated UA).
struct ClientMeta {
    ip_hash: Option<String>,
    user_agent: Option<String>,
}

fn client_meta(state: &AppState, headers: &HeaderMap, ip: Option<std::net::IpAddr>) -> ClientMeta {
    ClientMeta {
        ip_hash: ip.map(|ip| state.keys.hash_ip(&ip.to_string())),
        user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|ua| ua.chars().filter(|c| !c.is_control()).take(512).collect()),
    }
}

fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// Derives a valid org slug: sanitized prefix + random suffix.
fn personal_org_slug(seed: &str) -> String {
    let base: String = seed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let base: String = base.chars().take(40).collect();
    let base = base.trim_matches('-');
    let suffix = crate::crypto::hex(&crate::crypto::random_bytes::<3>());
    if base.is_empty() {
        format!("org-{suffix}")
    } else {
        format!("{base}-{suffix}")
    }
}

/// Inserts a new session row and returns signed cookies' values.
async fn issue_session(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
    family_id: Uuid,
    meta: &ClientMeta,
) -> Result<(Uuid, String, String), AppError> {
    let (refresh, refresh_hash) = state.keys.new_refresh_token();
    let session_id = sessions::insert(
        conn,
        sessions::NewSession {
            user_id,
            family_id,
            refresh_token_hash: &refresh_hash,
            ip_hash: meta.ip_hash.as_deref(),
            user_agent: meta.user_agent.as_deref(),
            expires_at: OffsetDateTime::now_utc() + Duration::seconds(REFRESH_TTL_SECS),
        },
    )
    .await?;
    let access = state.keys.issue_access(user_id, session_id)?;
    Ok((session_id, access, refresh))
}

async fn hash_blocking(state: &AppState, pw: String) -> Result<String, AppError> {
    let _permit = state
        .hash_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
    tokio::task::spawn_blocking(move || password::hash_password(&pw))
        .await
        .map_err(|e| AppError::Internal(e.into()))?
        .map_err(AppError::Internal)
}

async fn verify_blocking(
    state: &AppState,
    pw: String,
    hash: Option<String>,
) -> Result<bool, AppError> {
    let _permit = state
        .hash_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
    tokio::task::spawn_blocking(move || match hash {
        Some(h) => password::verify_password(&pw, &h),
        None => {
            password::dummy_verify(&pw);
            false
        }
    })
    .await
    .map_err(|e| AppError::Internal(e.into()))
}

pub async fn register(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    ip: ClientIp,
    ValidatedJson(req): ValidatedJson<RegisterReq>,
) -> Result<Response, AppError> {
    password::check_strength(&req.password).map_err(AppError::BadRequest)?;
    let email = normalize_email(&req.email);
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_owned);
    let hash = hash_blocking(&state, req.password).await?;
    let meta = client_meta(&state, &headers, ip.0);

    let mut tx = state.db.begin().await?;
    let user_id = users::insert(&mut tx, &email, Some(&hash), name.as_deref(), false)
        .await?
        .ok_or(AppError::Conflict("Unable to register with these details"))?;
    set_tenant_context(&mut tx, TenantCtx::user(user_id)).await?;
    let org_name = name.clone().unwrap_or_else(|| "Personal".to_string());
    let seed = email.split('@').next().unwrap_or("org").to_string();
    orgs::create(&mut tx, &org_name, &personal_org_slug(&seed)).await?;
    let (_sid, access, refresh) =
        issue_session(&state, &mut tx, user_id, Uuid::new_v4(), &meta).await?;
    audit::record(
        &mut tx,
        None,
        Some(user_id),
        "auth.register",
        Some("user"),
        Some(user_id),
        json!({}),
    )
    .await?;
    tx.commit().await?;

    let body =
        Json(json!({ "user": UserView { id: user_id, email, name, email_verified: false } }));
    Ok((
        StatusCode::CREATED,
        set_session_cookies(jar, access, refresh),
        body,
    )
        .into_response())
}

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    ip: ClientIp,
    ValidatedJson(req): ValidatedJson<LoginReq>,
) -> Result<Response, AppError> {
    let email = normalize_email(&req.email);
    let user = {
        let mut conn = state.db.acquire().await?;
        users::find_by_email(&mut conn, &email).await?
    };
    // Always perform exactly one Argon2id verification (real or dummy).
    let ok = verify_blocking(
        &state,
        req.password,
        user.as_ref().and_then(|u| u.password_hash.clone()),
    )
    .await?;
    let user = match (ok, user) {
        (true, Some(u)) => u,
        _ => return Err(AppError::Unauthorized),
    };
    let meta = client_meta(&state, &headers, ip.0);
    let mut tx = state.db.begin().await?;
    set_tenant_context(&mut tx, TenantCtx::user(user.id)).await?;
    let (_sid, access, refresh) =
        issue_session(&state, &mut tx, user.id, Uuid::new_v4(), &meta).await?;
    audit::record(
        &mut tx,
        None,
        Some(user.id),
        "auth.login",
        Some("user"),
        Some(user.id),
        json!({"method": "password"}),
    )
    .await?;
    tx.commit().await?;

    let body = Json(
        json!({ "user": UserView { id: user.id, email: user.email, name: user.name, email_verified: user.email_verified } }),
    );
    Ok((set_session_cookies(jar, access, refresh), body).into_response())
}

pub async fn refresh(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    ip: ClientIp,
) -> Result<Response, AppError> {
    let Some(presented) = jar
        .get(REFRESH_COOKIE)
        .map(|c| c.value().to_owned())
        .filter(|v| !v.is_empty())
    else {
        return Err(AppError::Unauthorized);
    };
    let hash = state.keys.hash_refresh(&presented);
    let meta = client_meta(&state, &headers, ip.0);

    let mut tx = state.db.begin().await?;
    let Some(sess) = sessions::lock_by_refresh_hash(&mut tx, &hash).await? else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            clear_session_cookies(jar),
            AppError::Unauthorized,
        )
            .into_response());
    };
    set_tenant_context(&mut tx, TenantCtx::user(sess.user_id)).await?;

    if let Some(revoked_at) = sess.revoked_at {
        let recently_rotated = sess.replaced_by.is_some()
            && OffsetDateTime::now_utc() - revoked_at < Duration::seconds(ROTATION_GRACE_SECS);
        if sess.replaced_by.is_some() && !recently_rotated {
            // A rotated token was replayed: assume theft, kill the whole family.
            let n = sessions::revoke_family(&mut tx, sess.family_id).await?;
            audit::record(
                &mut tx,
                None,
                Some(sess.user_id),
                "auth.refresh_reuse_detected",
                Some("session"),
                Some(sess.id),
                json!({ "revoked_sessions": n }),
            )
            .await?;
            tx.commit().await?;
            tracing::warn!(user = %sess.user_id, family = %sess.family_id, "refresh token reuse detected; family revoked");
            return Ok((
                StatusCode::UNAUTHORIZED,
                clear_session_cookies(jar),
                AppError::Unauthorized,
            )
                .into_response());
        }
        tx.rollback().await?;
        // Benign race: another tab already rotated; keep its cookies intact.
        return Err(AppError::Unauthorized);
    }
    if sess.expires_at <= OffsetDateTime::now_utc() {
        sessions::revoke(&mut tx, sess.id).await?;
        tx.commit().await?;
        return Ok((
            StatusCode::UNAUTHORIZED,
            clear_session_cookies(jar),
            AppError::Unauthorized,
        )
            .into_response());
    }

    let (new_id, access, refresh) =
        issue_session(&state, &mut tx, sess.user_id, sess.family_id, &meta).await?;
    sessions::mark_rotated(&mut tx, sess.id, new_id).await?;
    tx.commit().await?;
    Ok((
        set_session_cookies(jar, access, refresh),
        Json(json!({ "ok": true })),
    )
        .into_response())
}

pub async fn logout(State(state): State<AppState>, jar: CookieJar) -> Result<Response, AppError> {
    let mut conn = state.db.acquire().await?;
    if let Some(c) = jar.get(REFRESH_COOKIE).filter(|c| !c.value().is_empty()) {
        let hash = state.keys.hash_refresh(c.value());
        let mut tx = sqlx::Acquire::begin(&mut *conn).await?;
        if let Some(s) = sessions::lock_by_refresh_hash(&mut tx, &hash).await? {
            sessions::revoke_family(&mut tx, s.family_id).await?;
        }
        tx.commit().await?;
    }
    if let Some(claims) = jar
        .get(crate::middleware::auth::ACCESS_COOKIE)
        .and_then(|c| state.keys.verify_access(c.value()))
    {
        sessions::revoke(&mut conn, claims.sid).await?;
    }
    Ok((
        StatusCode::OK,
        clear_session_cookies(jar),
        Json(json!({ "ok": true })),
    )
        .into_response())
}

pub async fn me(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<serde_json::Value>, AppError> {
    let uid = user.user_id;
    let (profile, orgs) = tenant_tx(&state.db, TenantCtx::user(uid), |c| {
        Box::pin(async move {
            let profile = users::find_by_id(&mut *c, uid)
                .await?
                .ok_or(AppError::Unauthorized)?;
            let orgs = orgs::list_mine(&mut *c).await?;
            Ok((profile, orgs))
        })
    })
    .await?;
    Ok(Json(json!({
        "user": UserView { id: profile.id, email: profile.email, name: profile.name, email_verified: profile.email_verified },
        "organizations": orgs,
    })))
}

// ---------------------------------------------------------------------------
// GitHub OAuth (Authorization Code + PKCE S256 + HMAC-signed state cookie)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct OAuthState {
    state: String,
    verifier: String,
    /// Set when a signed-in user connects GitHub to their existing account
    /// (instead of signing in with it).
    #[serde(default)]
    link_user: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct StartQuery {
    mode: Option<String>,
}

enum OAuthOutcome {
    Login(String, String),
    Linked,
}

fn oauth_cookie(value: String, max_age: i64) -> Cookie<'static> {
    Cookie::build((OAUTH_COOKIE, value))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path(OAUTH_COOKIE_PATH)
        .max_age(Duration::seconds(max_age))
        .build()
}

fn github_redirect_uri(state: &AppState) -> String {
    let mut u = state.cfg.api_public_url.clone();
    u.set_path("/api/v1/auth/github/callback");
    u.set_query(None);
    u.to_string()
}

pub async fn github_start(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Query(q): Query<StartQuery>,
) -> Result<Response, AppError> {
    let gh = state.cfg.github_oauth.as_ref().ok_or(AppError::NotFound)?;
    let link_user = match q.mode.as_deref() {
        None | Some("login") => None,
        Some("link") => Some(
            crate::routes::scans::optional_user(&state, &headers)
                .await?
                .ok_or(AppError::Unauthorized)?,
        ),
        Some(_) => return Err(AppError::BadRequest("unknown mode")),
    };
    let st = OAuthState {
        state: random_token(),
        verifier: pkce_verifier(),
        link_user,
    };
    let mut url = url::Url::parse("https://github.com/login/oauth/authorize")
        .map_err(|e| AppError::Internal(e.into()))?;
    url.query_pairs_mut()
        .append_pair("client_id", &gh.client_id)
        .append_pair("redirect_uri", &github_redirect_uri(&state))
        .append_pair("scope", "read:user user:email")
        .append_pair("state", &st.state)
        .append_pair("code_challenge", &pkce_challenge(&st.verifier))
        .append_pair("code_challenge_method", "S256")
        .append_pair("allow_signup", "true");
    let signed = seal_cookie(&state.cipher, OAUTH_COOKIE, &st, OAUTH_TTL_SECS)?;
    Ok((
        jar.add(oauth_cookie(signed, OAUTH_TTL_SECS)),
        Redirect::to(url.as_str()),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

#[derive(Deserialize)]
struct GhToken {
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct GhUser {
    id: i64,
    login: String,
    name: Option<String>,
}

#[derive(Deserialize)]
struct GhEmail {
    email: String,
    primary: bool,
    verified: bool,
}

pub async fn github_callback(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    ip: ClientIp,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let jar_cleared = jar.clone().add(oauth_cookie(String::new(), 0));
    match github_callback_inner(&state, &jar, &headers, ip, q).await {
        Ok(OAuthOutcome::Login(access, refresh)) => {
            let mut dest = state.cfg.frontend_url.clone();
            dest.set_path("/dashboard");
            (
                set_session_cookies(jar_cleared, access, refresh),
                Redirect::to(dest.as_str()),
            )
                .into_response()
        }
        Ok(OAuthOutcome::Linked) => {
            let mut dest = state.cfg.frontend_url.clone();
            dest.set_path("/settings");
            dest.set_query(Some("github=connected"));
            (jar_cleared, Redirect::to(dest.as_str())).into_response()
        }
        Err(AppError::Conflict("github_linked_elsewhere")) => {
            let mut dest = state.cfg.frontend_url.clone();
            dest.set_path("/settings");
            dest.set_query(Some("github=linked_elsewhere"));
            (jar_cleared, Redirect::to(dest.as_str())).into_response()
        }
        Err(e) => {
            if let AppError::Internal(err) = &e {
                tracing::error!(request_id = %crate::error::current_request_id(), error = ?err, "github oauth failed");
            } else {
                tracing::warn!(reason = %e, "github oauth rejected");
            }
            let mut dest = state.cfg.frontend_url.clone();
            dest.set_path("/auth/signin");
            dest.set_query(Some("error=oauth_failed"));
            (jar_cleared, Redirect::to(dest.as_str())).into_response()
        }
    }
}

async fn github_callback_inner(
    state: &AppState,
    jar: &CookieJar,
    headers: &HeaderMap,
    ip: ClientIp,
    q: CallbackQuery,
) -> Result<OAuthOutcome, AppError> {
    let gh = state.cfg.github_oauth.as_ref().ok_or(AppError::NotFound)?;
    let (code, returned_state) = match (q.code, q.state) {
        (Some(c), Some(s)) if c.len() <= 256 && s.len() <= 256 => (c, s),
        _ => return Err(AppError::BadRequest("missing code or state")),
    };
    let saved: OAuthState = jar
        .get(OAUTH_COOKIE)
        .and_then(|c| open_cookie(&state.cipher, OAUTH_COOKIE, c.value()))
        .ok_or(AppError::Unauthorized)?;
    if !bool::from(saved.state.as_bytes().ct_eq(returned_state.as_bytes())) {
        return Err(AppError::Unauthorized);
    }

    let token: GhToken = state
        .http
        .post("https://github.com/login/oauth/access_token")
        .header(header::ACCEPT, "application/json")
        .form(&[
            ("client_id", gh.client_id.as_str()),
            ("client_secret", gh.client_secret.expose()),
            ("code", code.as_str()),
            ("redirect_uri", github_redirect_uri(state).as_str()),
            ("code_verifier", saved.verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|e| AppError::Internal(e.into()))?
        .error_for_status()
        .map_err(|e| AppError::Internal(e.into()))?
        .json()
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
    let access_token = token.access_token.ok_or(AppError::Unauthorized)?;

    let api = |path: &str| {
        state
            .http
            .get(format!("https://api.github.com{path}"))
            .bearer_auth(&access_token)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
    };
    let gh_user: GhUser = api("/user")
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| AppError::Internal(e.into()))?
        .json()
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
    let emails: Vec<GhEmail> = api("/user/emails")
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| AppError::Internal(e.into()))?
        .json()
        .await
        .map_err(|e| AppError::Internal(e.into()))?;
    let email = emails
        .into_iter()
        .find(|e| e.primary && e.verified)
        .map(|e| normalize_email(&e.email))
        .ok_or(AppError::BadRequest(
            "GitHub account has no verified primary email",
        ))?;

    let account_id = gh_user.id.to_string();
    let aad = format!("oauth:github:{account_id}");
    let sealed = state
        .cipher
        .encrypt(access_token.as_bytes(), aad.as_bytes())
        .map_err(|e| AppError::Internal(e.into()))?;
    let meta = client_meta(state, headers, ip.0);

    if let Some(link_user) = saved.link_user {
        // Connect GitHub to the signed-in account; never switch accounts.
        let mut tx = state.db.begin().await?;
        if let Some(owner) = users::find_oauth_user(&mut tx, "github", &account_id).await? {
            if owner != link_user {
                return Err(AppError::Conflict("github_linked_elsewhere"));
            }
        }
        set_tenant_context(&mut tx, TenantCtx::user(link_user)).await?;
        users::upsert_oauth_account(
            &mut tx,
            link_user,
            "github",
            &account_id,
            &sealed.ciphertext,
            &sealed.nonce,
        )
        .await?;
        audit::record(
            &mut tx,
            None,
            Some(link_user),
            "auth.github_connected",
            Some("user"),
            Some(link_user),
            json!({}),
        )
        .await?;
        tx.commit().await?;
        return Ok(OAuthOutcome::Linked);
    }

    let mut tx = state.db.begin().await?;
    let user_id = match users::find_oauth_user(&mut tx, "github", &account_id).await? {
        Some(uid) => uid,
        None => match users::find_by_email(&mut tx, &email).await? {
            Some(existing) => {
                if !existing.email_verified {
                    // Pre-hijack defence: an unverified local password for this
                    // email may belong to an attacker. Drop it and its sessions.
                    users::claim_unverified_for_oauth(&mut tx, existing.id).await?;
                    sessions::revoke_all_for_user(&mut tx, existing.id).await?;
                }
                existing.id
            }
            None => {
                let display = gh_user
                    .name
                    .clone()
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| gh_user.login.clone());
                let display: String = display.chars().take(120).collect();
                let uid = users::insert(&mut tx, &email, None, Some(&display), true)
                    .await?
                    .ok_or(AppError::Conflict("account exists"))?;
                set_tenant_context(&mut tx, TenantCtx::user(uid)).await?;
                orgs::create(&mut tx, &display, &personal_org_slug(&gh_user.login)).await?;
                uid
            }
        },
    };
    set_tenant_context(&mut tx, TenantCtx::user(user_id)).await?;
    users::upsert_oauth_account(
        &mut tx,
        user_id,
        "github",
        &account_id,
        &sealed.ciphertext,
        &sealed.nonce,
    )
    .await?;
    let (_sid, access, refresh) =
        issue_session(state, &mut tx, user_id, Uuid::new_v4(), &meta).await?;
    audit::record(
        &mut tx,
        None,
        Some(user_id),
        "auth.login",
        Some("user"),
        Some(user_id),
        json!({"method": "github"}),
    )
    .await?;
    tx.commit().await?;
    Ok(OAuthOutcome::Login(access, refresh))
}

/// Client IP extractor (honours `TRUST_PROXY_HEADERS`).
pub struct ClientIp(pub Option<std::net::IpAddr>);

impl axum::extract::FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(crate::middleware::client_ip(
            parts,
            state.cfg.trust_proxy_headers,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::personal_org_slug;

    #[test]
    fn org_slugs_match_db_constraint() {
        let re_ok = |s: &str| {
            s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !s.starts_with('-')
                && !s.ends_with('-')
        };
        for seed in ["Jane.Doe+test", "---", "Ünïcödé", &"x".repeat(200), "a"] {
            let s = personal_org_slug(seed);
            assert!(re_ok(&s), "{seed} -> {s}");
        }
    }
}
