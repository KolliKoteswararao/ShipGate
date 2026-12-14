//! Router assembly: every route, its rate limit, and the global layer stack.

use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::{delete, get, post, put};
use axum::Router;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::error::{not_found, panic_response, request_context};
use crate::middleware::rate_limit::{enforce, policies, Policy};
use crate::middleware::{
    auth::csrf_origin_guard, rbac::admin_guard, security_headers::security_headers,
};
use crate::routes::{
    admin, auth, badge, billing, certificates, findings, health, orgs, projects, scans,
};
use crate::state::AppState;

pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

pub fn build_router(state: AppState) -> Router {
    let rl = |policy: Policy| from_fn_with_state((state.clone(), policy), enforce);
    let auth_routes = Router::new()
        .route(
            "/register",
            post(auth::register).layer(rl(policies::REGISTER)),
        )
        .route("/login", post(auth::login).layer(rl(policies::LOGIN)))
        .route("/refresh", post(auth::refresh).layer(rl(policies::REFRESH)))
        .route("/logout", post(auth::logout).layer(rl(policies::MUTATION)))
        .route(
            "/github",
            get(auth::github_start).layer(rl(policies::OAUTH)),
        )
        .route(
            "/github/callback",
            get(auth::github_callback).layer(rl(policies::OAUTH)),
        );

    let scan_routes = Router::new()
        .route(
            "/guest",
            post(scans::create_guest).layer(rl(policies::GUEST_SCAN)),
        )
        .route("/", post(scans::create).layer(rl(policies::SCAN_CREATE)))
        .route("/{id}", get(scans::get).layer(rl(policies::SCAN_READ)))
        .route(
            "/{id}/stream",
            get(scans::stream).layer(rl(policies::SCAN_STREAM)),
        )
        .route(
            "/{id}/reverify/{check_key}",
            post(scans::reverify).layer(rl(policies::SCAN_CREATE)),
        )
        .route(
            "/{id}/certificate.pdf",
            get(certificates::certificate_pdf).layer(rl(policies::CERTIFICATE)),
        );

    let finding_routes = Router::new()
        .route("/{id}", get(findings::get).layer(rl(policies::SCAN_READ)))
        .route(
            "/{id}/generate-fix",
            post(findings::generate_fix).layer(rl(policies::AUTOFIX)),
        )
        .route(
            "/{id}/open-pr",
            post(findings::open_pr).layer(rl(policies::FIX_PR)),
        );

    let org_routes = Router::new()
        .route(
            "/{org_id}/projects",
            get(projects::list)
                .layer(rl(policies::DASHBOARD_READ))
                .merge(post(projects::create).layer(rl(policies::MUTATION))),
        )
        .route(
            "/{org_id}/projects/{id}",
            get(projects::get).layer(rl(policies::DASHBOARD_READ)),
        )
        .route(
            "/{org_id}/projects/{id}/github",
            post(projects::link_github)
                .layer(rl(policies::SETTINGS))
                .merge(delete(projects::unlink_github).layer(rl(policies::SETTINGS))),
        )
        .route(
            "/{org_id}/scans",
            get(projects::recent_scans).layer(rl(policies::DASHBOARD_READ)),
        )
        .route(
            "/{org_id}/settings",
            get(orgs::settings).layer(rl(policies::DASHBOARD_READ)),
        )
        .route(
            "/{org_id}/ai-key",
            put(orgs::put_ai_key)
                .layer(rl(policies::SETTINGS))
                .merge(delete(orgs::delete_ai_key).layer(rl(policies::SETTINGS))),
        )
        .route(
            "/{org_id}/branding",
            put(orgs::put_branding).layer(rl(policies::SETTINGS)),
        )
        .route(
            "/{org_id}/billing",
            get(billing::status).layer(rl(policies::DASHBOARD_READ)),
        )
        .route(
            "/{org_id}/projects/{id}/ci-gate",
            put(billing::set_ci_gate).layer(rl(policies::SETTINGS)),
        );

    let api_v1 = Router::new()
        .route(
            "/billing/checkout",
            post(billing::checkout).layer(rl(policies::BILLING)),
        )
        .nest("/auth", auth_routes)
        .nest("/scans", scan_routes)
        .nest("/orgs", org_routes)
        .nest("/findings", finding_routes)
        .route(
            "/certificates/{id}",
            get(certificates::verify).layer(rl(policies::CERT_VERIFY)),
        )
        .route(
            "/badge/{file}",
            get(badge::badge).layer(rl(policies::BADGE)),
        )
        .route("/me", get(auth::me))
        .layer(from_fn_with_state(state.clone(), csrf_origin_guard));

    // Provider webhooks are server-to-server: no cookies, no Origin header, so
    // they sit outside the CSRF guard. Each handler verifies an HMAC signature
    // over the raw body before reading anything from it.
    let webhook_routes = Router::new()
        .route("/stripe", post(billing::stripe_webhook))
        .route("/razorpay", post(billing::razorpay_webhook))
        .route("/github", post(billing::github_webhook))
        .layer(rl(policies::WEBHOOK));
    let api_v1 = api_v1.nest("/webhooks", webhook_routes);

    let admin_routes = Router::new()
        .route("/metrics", get(admin::metrics))
        .layer(from_fn_with_state(state.clone(), admin_guard));

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(
            state
                .cfg
                .allowed_origins
                .iter()
                .filter_map(|o| HeaderValue::from_str(o).ok()),
        ))
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            HeaderName::from_static("x-request-id"),
        ])
        .expose_headers([
            HeaderName::from_static("x-request-id"),
            header::RETRY_AFTER,
            HeaderName::from_static("ratelimit-limit"),
            HeaderName::from_static("ratelimit-remaining"),
        ])
        .max_age(Duration::from_secs(600));

    Router::new()
        .route("/healthz", get(health::healthz))
        .nest("/api/v1", api_v1)
        .nest(&state.cfg.admin_route_prefix, admin_routes)
        .fallback(not_found)
        .method_not_allowed_fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        // Router::layer: each call wraps the previous, so the LAST is outermost.
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(cors)
        .layer(CatchPanicLayer::custom(panic_response))
        .layer(from_fn(request_context))
        .layer(from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .with_state(state)
}
