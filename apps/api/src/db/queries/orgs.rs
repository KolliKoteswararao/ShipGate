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

#[derive(Debug, Clone, serde::Serialize)]
pub struct OrgSettings {
    pub id: Uuid,
    pub name: String,
    pub plan_tier: String,
    pub ai_key_configured: bool,
    pub agency_brand_name: Option<String>,
    pub agency_logo_url: Option<String>,
}

pub async fn settings(conn: &mut PgConnection, org_id: Uuid) -> sqlx::Result<Option<OrgSettings>> {
    sqlx::query_as!(
        OrgSettings,
        r#"SELECT id, name, plan_tier, (encrypted_byok_key IS NOT NULL) AS "ai_key_configured!",
                  agency_brand_name, agency_logo_url
           FROM organizations WHERE id = $1"#,
        org_id
    )
    .fetch_optional(conn)
    .await
}

/// Stores (or clears, with `None`) the org's encrypted AI key. RLS allows it
/// for owners/admins of the active org only.
pub async fn set_ai_key(
    conn: &mut PgConnection,
    org_id: Uuid,
    sealed: Option<(&[u8], &[u8])>,
) -> sqlx::Result<bool> {
    let (ct, nonce) = sealed.unzip();
    let r = sqlx::query!(
        r#"UPDATE organizations SET encrypted_byok_key = $2, byok_nonce = $3 WHERE id = $1"#,
        org_id,
        ct,
        nonce
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn set_branding(
    conn: &mut PgConnection,
    org_id: Uuid,
    brand_name: Option<&str>,
    logo_url: Option<&str>,
) -> sqlx::Result<bool> {
    let r = sqlx::query!(
        r#"UPDATE organizations SET agency_brand_name = $2, agency_logo_url = $3 WHERE id = $1"#,
        org_id,
        brand_name,
        logo_url
    )
    .execute(conn)
    .await?;
    Ok(r.rows_affected() == 1)
}
