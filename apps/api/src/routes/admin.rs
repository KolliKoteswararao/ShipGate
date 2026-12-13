//! Hidden admin surface. Mounted only under `ADMIN_ROUTE_PREFIX` and wrapped
//! by `rbac::admin_guard` (IP allowlist + live superadmin session, 404 otherwise).

use axum::extract::State;
use axum::Json;
use serde_json::json;

use crate::db::{tenant_tx, TenantCtx};
use crate::error::AppError;
use crate::middleware::auth::AuthUser;
use crate::state::AppState;

fn resident_memory_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

pub async fn metrics(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<serde_json::Value>, AppError> {
    // app.admin_metrics() re-checks superadmin inside the database.
    let m = tenant_tx(&state.db, TenantCtx::user(user.user_id), |c| {
        Box::pin(async move {
            Ok(sqlx::query!(
                r#"SELECT users AS "users!", organizations AS "organizations!", projects AS "projects!",
                          scans_total AS "scans_total!", scans_last_24h AS "scans_last_24h!",
                          active_sessions AS "active_sessions!"
                   FROM app.admin_metrics()"#
            )
            .fetch_one(&mut *c)
            .await?)
        })
    })
    .await?;
    Ok(Json(json!({
        "users": m.users,
        "organizations": m.organizations,
        "projects": m.projects,
        "scans_total": m.scans_total,
        "scans_last_24h": m.scans_last_24h,
        "active_sessions": m.active_sessions,
        "process": {
            "uptime_secs": state.started_at.elapsed().as_secs(),
            "rss_bytes": resident_memory_bytes(),
            "db_pool_size": state.db.size(),
            "db_pool_idle": state.db.num_idle(),
        }
    })))
}
