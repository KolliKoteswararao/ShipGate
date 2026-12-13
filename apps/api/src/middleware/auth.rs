//! Cookie-based authentication guard and CSRF origin enforcement.
//!
//! * `sg_access`  — 15-minute HS256 JWT, `HttpOnly; Secure; SameSite=Lax; Path=/`
//! * `sg_refresh` — opaque 256-bit token (only its HMAC is stored), 7 days,
//!   `HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth` so it is sent only to
//!   the auth endpoints.
//!
//! Tokens never appear in response bodies, so the frontend never stores them in
//! `localStorage`.

use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{header, Method};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::{Cookie, SameSite};
use axum_extra::extract::CookieJar;
use uuid::Uuid;

use crate::config::normalize_origin;
use crate::db::queries::sessions;
use crate::error::AppError;
use crate::state::AppState;
use crate::tokens::{ACCESS_TTL_SECS, REFRESH_TTL_SECS};

pub const ACCESS_COOKIE: &str = "sg_access";
pub const REFRESH_COOKIE: &str = "sg_refresh";
pub const REFRESH_PATH: &str = "/api/v1/auth";

/// An authenticated user with a live (non-revoked, unexpired) session.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub role: String,
}

impl AuthUser {
    pub fn is_superadmin(&self) -> bool {
        self.role == "superadmin"
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(u) = parts.extensions.get::<AuthUser>() {
            return Ok(u.clone());
        }
        let jar = CookieJar::from_headers(&parts.headers);
        let token = jar.get(ACCESS_COOKIE).ok_or(AppError::Unauthorized)?;
        let claims = state
            .keys
            .verify_access(token.value())
            .ok_or(AppError::Unauthorized)?;
        // Session must still be live: logout / reuse-detection take effect
        // immediately, not after the access token expires.
        let mut conn = state.db.acquire().await?;
        let role = sessions::active_session_role(&mut conn, claims.sid, claims.sub)
            .await?
            .ok_or(AppError::Unauthorized)?;
        let user = AuthUser {
            user_id: claims.sub,
            session_id: claims.sid,
            role,
        };
        parts.extensions.insert(user.clone());
        Ok(user)
    }
}

fn base_cookie(
    name: &'static str,
    value: String,
    path: &'static str,
    max_age_secs: i64,
) -> Cookie<'static> {
    Cookie::build((name, value))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .path(path)
        .max_age(time::Duration::seconds(max_age_secs))
        .build()
}

pub fn set_session_cookies(jar: CookieJar, access: String, refresh: String) -> CookieJar {
    jar.add(base_cookie(ACCESS_COOKIE, access, "/", ACCESS_TTL_SECS))
        .add(base_cookie(
            REFRESH_COOKIE,
            refresh,
            REFRESH_PATH,
            REFRESH_TTL_SECS,
        ))
}

pub fn clear_session_cookies(jar: CookieJar) -> CookieJar {
    jar.add(base_cookie(ACCESS_COOKIE, String::new(), "/", 0))
        .add(base_cookie(REFRESH_COOKIE, String::new(), REFRESH_PATH, 0))
}

/// CSRF defence in depth (on top of SameSite=Lax + JSON-only bodies):
/// for every state-changing request, an `Origin` (or `Referer`) header, when
/// present, must exactly match `ALLOWED_ORIGINS`. Requests without either
/// header are accepted only if they carry no session cookies (non-browser
/// clients with no ambient credentials cannot be forged cross-site).
pub async fn csrf_origin_guard(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let headers = req.headers();
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get(header::REFERER)
                .and_then(|v| v.to_str().ok())
                .and_then(|r| url::Url::parse(r).ok())
                .map(|u| u.origin().ascii_serialization())
        });
    let allowed = match origin {
        Some(o) => normalize_origin(&o).is_some_and(|o| state.cfg.allowed_origins.contains(&o)),
        None => {
            let jar = CookieJar::from_headers(headers);
            jar.get(ACCESS_COOKIE).is_none() && jar.get(REFRESH_COOKIE).is_none()
        }
    };
    if !allowed {
        tracing::warn!(path = %req.uri().path(), "blocked cross-origin state-changing request");
        return AppError::Forbidden.into_response();
    }
    next.run(req).await
}
