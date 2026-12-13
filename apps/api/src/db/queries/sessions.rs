use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub family_id: Uuid,
    pub replaced_by: Option<Uuid>,
    pub expires_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

pub struct NewSession<'a> {
    pub user_id: Uuid,
    pub family_id: Uuid,
    pub refresh_token_hash: &'a str,
    pub ip_hash: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub expires_at: OffsetDateTime,
}

pub async fn insert(conn: &mut PgConnection, s: NewSession<'_>) -> sqlx::Result<Uuid> {
    sqlx::query_scalar!(
        r#"INSERT INTO sessions (user_id, family_id, refresh_token_hash, ip_hash, user_agent, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6) RETURNING id"#,
        s.user_id,
        s.family_id,
        s.refresh_token_hash,
        s.ip_hash,
        s.user_agent,
        s.expires_at
    )
    .fetch_one(conn)
    .await
}

/// Locks the session row for the duration of the transaction.
pub async fn lock_by_refresh_hash(
    conn: &mut PgConnection,
    hash: &str,
) -> sqlx::Result<Option<SessionRow>> {
    sqlx::query_as!(
        SessionRow,
        r#"SELECT id, user_id, family_id, replaced_by, expires_at, revoked_at
           FROM sessions WHERE refresh_token_hash = $1 FOR UPDATE"#,
        hash
    )
    .fetch_optional(conn)
    .await
}

pub async fn mark_rotated(
    conn: &mut PgConnection,
    id: Uuid,
    replaced_by: Uuid,
) -> sqlx::Result<()> {
    sqlx::query!(
        "UPDATE sessions SET revoked_at = now(), replaced_by = $2 WHERE id = $1",
        id,
        replaced_by
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn revoke(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query!(
        "UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
        id
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn revoke_family(conn: &mut PgConnection, family_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query!(
        "UPDATE sessions SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL",
        family_id
    )
    .execute(conn)
    .await?
    .rows_affected())
}

pub async fn revoke_all_for_user(conn: &mut PgConnection, user_id: Uuid) -> sqlx::Result<u64> {
    Ok(sqlx::query!(
        "UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
        user_id
    )
    .execute(conn)
    .await?
    .rows_affected())
}

/// The user's role if `session_id` is live and belongs to `user_id`.
pub async fn active_session_role(
    conn: &mut PgConnection,
    session_id: Uuid,
    user_id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar!(
        r#"SELECT u.role FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.id = $1 AND s.user_id = $2 AND s.revoked_at IS NULL AND s.expires_at > now()"#,
        session_id,
        user_id
    )
    .fetch_optional(conn)
    .await
}
