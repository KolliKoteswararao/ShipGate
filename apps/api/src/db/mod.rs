//! Database pool and the transaction-scoped RLS helper.
//!
//! Every tenant-data query MUST run inside [`with_tenant_tx`]. It opens a
//! transaction and sets `app.current_user_id`, `app.current_org_id` and
//! `app.current_scan_id` with `set_config(..., is_local => true)`, so the values
//! disappear at COMMIT/ROLLBACK and can never leak to the next borrower of a
//! pooled connection.

pub mod queries;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::error::AppError;

/// The tenant context applied to one transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TenantCtx {
    pub user_id: Option<Uuid>,
    pub org_id: Option<Uuid>,
    /// Capability for an anonymous guest scan (its unguessable id).
    pub scan_id: Option<Uuid>,
}

impl TenantCtx {
    pub fn user(user_id: Uuid) -> Self {
        Self {
            user_id: Some(user_id),
            ..Default::default()
        }
    }
    pub fn org(user_id: Uuid, org_id: Uuid) -> Self {
        Self {
            user_id: Some(user_id),
            org_id: Some(org_id),
            scan_id: None,
        }
    }
    pub fn guest_scan(scan_id: Uuid) -> Self {
        Self {
            scan_id: Some(scan_id),
            ..Default::default()
        }
    }
}

pub type TxFuture<'c, T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'c>>;

pub async fn connect(database_url: &str, max_connections: u32) -> anyhow::Result<PgPool> {
    let opts: PgConnectOptions = database_url.parse()?;
    let opts = opts.application_name("shipgate-api");
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .min_connections(0)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Duration::from_secs(300))
        .max_lifetime(Duration::from_secs(1800))
        .connect_with(opts)
        .await?;
    Ok(pool)
}

/// Refuses to run as a role that could bypass RLS.
pub async fn assert_least_privilege(pool: &PgPool) -> anyhow::Result<()> {
    let row = sqlx::query!(
        r#"SELECT current_user AS "role!", rolsuper AS "is_super!", rolbypassrls AS "bypass!"
           FROM pg_roles WHERE rolname = current_user"#
    )
    .fetch_one(pool)
    .await?;
    if row.is_super || row.bypass {
        anyhow::bail!(
            "database role '{}' is a superuser or has BYPASSRLS; connect as shipgate_app",
            row.role
        );
    }
    Ok(())
}

/// Applies `ctx` to the current transaction (transaction-local settings).
pub async fn set_tenant_context(
    conn: &mut PgConnection,
    ctx: TenantCtx,
) -> Result<(), sqlx::Error> {
    let fmt = |v: Option<Uuid>| v.map(|u| u.to_string()).unwrap_or_default();
    sqlx::query!(
        r#"SELECT set_config('app.current_user_id', $1, true) AS "u!",
                  set_config('app.current_org_id',  $2, true) AS "o!",
                  set_config('app.current_scan_id', $3, true) AS "s!""#,
        fmt(ctx.user_id),
        fmt(ctx.org_id),
        fmt(ctx.scan_id),
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(())
}

/// Runs `f` inside a transaction scoped to `ctx`. Commits on `Ok`, rolls back
/// on `Err` (or panic/drop).
///
/// ```ignore
/// let projects = with_tenant_tx(&pool, TenantCtx::org(user, org), |c| Box::pin(async move {
///     Ok(sqlx::query!("SELECT id, name FROM projects").fetch_all(&mut *c).await?)
/// })).await?;
/// ```
pub async fn with_tenant_tx<T, E, F>(pool: &PgPool, ctx: TenantCtx, f: F) -> Result<T, E>
where
    F: for<'c> FnOnce(&'c mut PgConnection) -> TxFuture<'c, T, E> + Send,
    T: Send,
    E: From<sqlx::Error> + Send,
{
    let mut tx = pool.begin().await?;
    set_tenant_context(&mut tx, ctx).await?;
    let out = f(&mut tx).await?;
    tx.commit().await?;
    Ok(out)
}

/// Convenience alias with the API's error type.
pub async fn tenant_tx<T, F>(pool: &PgPool, ctx: TenantCtx, f: F) -> Result<T, AppError>
where
    F: for<'c> FnOnce(&'c mut PgConnection) -> TxFuture<'c, T, AppError> + Send,
    T: Send,
{
    with_tenant_tx(pool, ctx, f).await
}
