use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

/// Appends an audit entry. RLS requires `actor` to equal the context user and
/// `org_id` (if any) to be the active tenant.
pub async fn record(
    conn: &mut PgConnection,
    org_id: Option<Uuid>,
    actor: Option<Uuid>,
    action: &str,
    resource_type: Option<&str>,
    resource_id: Option<Uuid>,
    metadata: Value,
) -> sqlx::Result<()> {
    sqlx::query!(
        r#"INSERT INTO audit_logs (org_id, actor_user_id, action, resource_type, resource_id, metadata)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
        org_id,
        actor,
        action,
        resource_type,
        resource_id,
        metadata
    )
    .execute(conn)
    .await?;
    Ok(())
}
