use sqlx::PgConnection;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: Uuid,
    pub email: String,
    pub password_hash: Option<String>,
    pub name: Option<String>,
    pub role: String,
    pub email_verified: bool,
}

pub async fn find_by_email(conn: &mut PgConnection, email: &str) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as!(
        UserRow,
        r#"SELECT id, email::text AS "email!", password_hash, name, role, email_verified
           FROM users WHERE email = ($1::text)::citext"#,
        email
    )
    .fetch_optional(conn)
    .await
}

pub async fn find_by_id(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as!(
        UserRow,
        r#"SELECT id, email::text AS "email!", password_hash, name, role, email_verified
           FROM users WHERE id = $1"#,
        id
    )
    .fetch_optional(conn)
    .await
}

/// Inserts a user; returns None if the email is already taken.
pub async fn insert(
    conn: &mut PgConnection,
    email: &str,
    password_hash: Option<&str>,
    name: Option<&str>,
    email_verified: bool,
) -> sqlx::Result<Option<Uuid>> {
    let row = sqlx::query!(
        r#"INSERT INTO users (email, password_hash, name, email_verified)
           VALUES (($1::text)::citext, $2, $3, $4)
           ON CONFLICT (email) DO NOTHING
           RETURNING id"#,
        email,
        password_hash,
        name,
        email_verified
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|r| r.id))
}

/// Account-takeover defence when a verified OAuth identity claims an email
/// whose local account was never verified: drop the unverified password.
pub async fn claim_unverified_for_oauth(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<()> {
    sqlx::query!(
        "UPDATE users SET password_hash = NULL, email_verified = true WHERE id = $1 AND email_verified = false",
        id
    )
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn find_oauth_user(
    conn: &mut PgConnection,
    provider: &str,
    account_id: &str,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar!(
        "SELECT user_id FROM oauth_accounts WHERE provider = $1 AND provider_account_id = $2",
        provider,
        account_id
    )
    .fetch_optional(conn)
    .await
}

pub async fn upsert_oauth_account(
    conn: &mut PgConnection,
    user_id: Uuid,
    provider: &str,
    account_id: &str,
    encrypted_token: &[u8],
    nonce: &[u8],
) -> sqlx::Result<()> {
    sqlx::query!(
        r#"INSERT INTO oauth_accounts (user_id, provider, provider_account_id, encrypted_access_token, nonce)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (provider, provider_account_id)
           DO UPDATE SET encrypted_access_token = EXCLUDED.encrypted_access_token, nonce = EXCLUDED.nonce
           WHERE oauth_accounts.user_id = EXCLUDED.user_id"#,
        user_id,
        provider,
        account_id,
        encrypted_token,
        nonce
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// The user's linked GitHub account: (account id, encrypted token, nonce).
pub async fn github_token(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> sqlx::Result<Option<(String, Vec<u8>, Vec<u8>)>> {
    let row = sqlx::query!(
        r#"SELECT provider_account_id, encrypted_access_token, nonce
           FROM oauth_accounts
           WHERE user_id = $1 AND provider = 'github'
           ORDER BY created_at DESC LIMIT 1"#,
        user_id
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|r| Some((r.provider_account_id, r.encrypted_access_token?, r.nonce?))))
}
