//! Billing queries. Entitlements and plan tiers are written only through the
//! SECURITY DEFINER functions of migration 0005, after a webhook verified;
//! tenant reads run inside `with_tenant_tx` like everything else.

use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::billing::EntitlementChange;

#[derive(Debug, Clone, serde::Serialize)]
pub struct EntitlementRow {
    pub id: Uuid,
    pub project_id: Option<Uuid>,
    pub kind: String,
    pub provider: String,
    pub active: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub valid_until: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// True when this provider event id was already processed.
pub async fn webhook_seen(conn: &mut PgConnection, event_id: &str) -> sqlx::Result<bool> {
    let n = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM webhook_events WHERE event_id = $1"#,
        event_id
    )
    .fetch_one(conn)
    .await?;
    Ok(n > 0)
}

/// Records the event; false when another delivery recorded it first.
pub async fn record_webhook(
    conn: &mut PgConnection,
    provider: &str,
    event_id: &str,
    payload_hash: &str,
) -> sqlx::Result<bool> {
    let row = sqlx::query_scalar!(
        r#"INSERT INTO webhook_events (provider, event_id, payload_hash)
           VALUES ($1, $2, $3)
           ON CONFLICT (event_id) DO NOTHING
           RETURNING id"#,
        provider,
        event_id,
        payload_hash
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.is_some())
}

/// Applies a provider-confirmed entitlement; returns the org's new plan tier.
pub async fn apply_entitlement(
    conn: &mut PgConnection,
    provider: &str,
    c: &EntitlementChange,
) -> sqlx::Result<String> {
    let tier = sqlx::query_scalar!(
        r#"SELECT app.apply_entitlement($1, $2, $3, $4, $5, $6, $7) AS "tier!""#,
        c.org_id,
        c.project_id,
        c.sku.kind(),
        provider,
        c.provider_ref,
        c.active,
        c.valid_until
    )
    .fetch_one(&mut *conn)
    .await?;
    if let Some(customer) = &c.customer_id {
        sqlx::query!(
            "SELECT app.set_billing_customer($1, $2, $3)",
            c.org_id,
            provider,
            customer
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(tier)
}

/// The entitlement kind covering `project` right now (subscriptions cover
/// every project of the org), strongest first; `None` on the free plan.
pub async fn covering_kind(
    conn: &mut PgConnection,
    org_id: Uuid,
    project_id: Option<Uuid>,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar!(
        r#"SELECT kind FROM entitlements
           WHERE org_id = $1 AND active AND valid_until > now()
             AND (project_id IS NULL OR project_id = $2)
           ORDER BY CASE kind WHEN 'agency_sub' THEN 0 WHEN 'solo_sub' THEN 1 ELSE 2 END
           LIMIT 1"#,
        org_id,
        project_id
    )
    .fetch_optional(conn)
    .await
}

/// `agency`, `solo` or `free`, from live subscriptions (a lapsed one stops
/// counting at valid_until even before its webhook arrives).
pub async fn effective_tier(conn: &mut PgConnection, org_id: Uuid) -> sqlx::Result<String> {
    let kind = covering_kind(conn, org_id, None).await?;
    Ok(match kind.as_deref() {
        Some("agency_sub") => "agency",
        Some("solo_sub") => "solo",
        _ => "free",
    }
    .to_string())
}

pub async fn list(conn: &mut PgConnection, org_id: Uuid) -> sqlx::Result<Vec<EntitlementRow>> {
    sqlx::query_as!(
        EntitlementRow,
        r#"SELECT id, project_id, kind, provider, active, valid_until, created_at
           FROM entitlements WHERE org_id = $1
           ORDER BY created_at DESC LIMIT 50"#,
        org_id
    )
    .fetch_all(conn)
    .await
}

/// The org's stored customer id at `provider` (`stripe` or `razorpay`).
pub async fn customer_id(
    conn: &mut PgConnection,
    org_id: Uuid,
    provider: &str,
) -> sqlx::Result<Option<String>> {
    let row = sqlx::query!(
        "SELECT stripe_customer_id, razorpay_customer_id FROM organizations WHERE id = $1",
        org_id
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|r| match provider {
        "stripe" => r.stripe_customer_id,
        "razorpay" => r.razorpay_customer_id,
        _ => None,
    }))
}

#[derive(Debug, Clone)]
pub struct GateRoute {
    pub project_id: Uuid,
    pub org_id: Uuid,
    pub acting_user: Uuid,
}

/// Projects whose CI gate covers this installation + repository.
pub async fn ci_gate_route(
    conn: &mut PgConnection,
    installation_id: i64,
    repo: &str,
) -> sqlx::Result<Vec<GateRoute>> {
    let rows = sqlx::query!(
        r#"SELECT project_id AS "project_id!", org_id AS "org_id!", acting_user AS "acting_user!"
           FROM app.ci_gate_route($1, $2)"#,
        installation_id,
        repo
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| GateRoute {
            project_id: r.project_id,
            org_id: r.org_id,
            acting_user: r.acting_user,
        })
        .collect())
}

/// Turns the CI gate on or off (owner/admin only, enforced by RLS + caller).
pub async fn set_ci_gate(
    conn: &mut PgConnection,
    org_id: Uuid,
    project_id: Uuid,
    enabled: bool,
    by: Uuid,
) -> sqlx::Result<bool> {
    let r = sqlx::query!(
        r#"UPDATE projects
           SET ci_gate_enabled = $3,
               ci_gate_enabled_by = CASE WHEN $3 THEN $4::uuid ELSE NULL END
           WHERE id = $1 AND org_id = $2"#,
        project_id,
        org_id,
        enabled,
        by
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}
