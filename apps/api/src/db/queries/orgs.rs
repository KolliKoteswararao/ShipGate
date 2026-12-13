use sqlx::PgConnection;
use uuid::Uuid;

#[derive(Debug, Clone, serde::Serialize)]
pub struct MyOrg {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub plan_tier: String,
    pub role: String,
}

/// Requires a context with `user_id` set (RLS enforces visibility).
pub async fn create(conn: &mut PgConnection, name: &str, slug: &str) -> sqlx::Result<Uuid> {
    sqlx::query_scalar!(
        r#"SELECT app.create_organization($1, $2) AS "id!""#,
        name,
        slug
    )
    .fetch_one(conn)
    .await
}

/// Orgs visible to the current user (RLS: own memberships only).
pub async fn list_mine(conn: &mut PgConnection) -> sqlx::Result<Vec<MyOrg>> {
    sqlx::query_as!(
        MyOrg,
        r#"SELECT o.id, o.name, o.slug, o.plan_tier, m.role
           FROM organizations o JOIN org_members m ON m.org_id = o.id
           WHERE m.user_id = app.current_user_id()
           ORDER BY o.created_at"#
    )
    .fetch_all(conn)
    .await
}

/// The current user's role in `org_id`, if a member. Handler-level ownership
/// assertion that complements RLS.
pub async fn member_role(conn: &mut PgConnection, org_id: Uuid) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar!(
        "SELECT role FROM org_members WHERE org_id = $1 AND user_id = app.current_user_id()",
        org_id
    )
    .fetch_optional(conn)
    .await
}
