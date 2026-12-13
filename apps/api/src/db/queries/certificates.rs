//! Certificate queries. Issuing runs in `TenantCtx::org(..)`; the public
//! verification read goes through `app.certificate_public`, which returns only
//! the signed payload that is printed on the PDF anyway.

use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct CheckVerdict {
    pub check_number: i16,
    pub check_key: String,
    pub status: String,
    pub severity: String,
}

#[derive(Debug, Clone)]
pub struct Branding {
    pub plan_tier: String,
    pub agency_brand_name: Option<String>,
    pub agency_logo_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Issued {
    pub id: Uuid,
    pub issued_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct PublicCertificate {
    pub payload: serde_json::Value,
    pub payload_sha256: String,
    pub signature: String,
    pub key_id: String,
    pub issued_at: OffsetDateTime,
}

pub async fn verdicts(conn: &mut PgConnection, scan_id: Uuid) -> sqlx::Result<Vec<CheckVerdict>> {
    sqlx::query_as!(
        CheckVerdict,
        r#"SELECT check_number, check_key, status, severity
           FROM scan_findings WHERE scan_id = $1
           ORDER BY check_number"#,
        scan_id
    )
    .fetch_all(conn)
    .await
}

pub async fn project_name(
    conn: &mut PgConnection,
    project_id: Uuid,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar!(r#"SELECT name FROM projects WHERE id = $1"#, project_id)
        .fetch_optional(conn)
        .await
}

pub async fn branding(conn: &mut PgConnection, org_id: Uuid) -> sqlx::Result<Option<Branding>> {
    sqlx::query_as!(
        Branding,
        r#"SELECT plan_tier, agency_brand_name, agency_logo_url
           FROM organizations WHERE id = $1"#,
        org_id
    )
    .fetch_optional(conn)
    .await
}

/// The certificate already issued for exactly this signed content, if any.
pub async fn existing(
    conn: &mut PgConnection,
    scan_id: Uuid,
    payload_sha256: &str,
) -> sqlx::Result<Option<Issued>> {
    sqlx::query_as!(
        Issued,
        r#"SELECT id, issued_at FROM certificates WHERE scan_id = $1 AND payload_sha256 = $2"#,
        scan_id,
        payload_sha256
    )
    .fetch_optional(conn)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn insert(
    conn: &mut PgConnection,
    id: Uuid,
    scan_id: Uuid,
    org_id: Uuid,
    payload: &serde_json::Value,
    payload_sha256: &str,
    signature: &str,
    key_id: &str,
    issued_by: Uuid,
) -> sqlx::Result<Issued> {
    sqlx::query_as!(
        Issued,
        r#"INSERT INTO certificates (id, scan_id, org_id, payload, payload_sha256, signature, key_id, issued_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING id, issued_at"#,
        id,
        scan_id,
        org_id,
        payload,
        payload_sha256,
        signature,
        key_id,
        issued_by
    )
    .fetch_one(conn)
    .await
}

pub async fn public(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<Option<PublicCertificate>> {
    sqlx::query_as!(
        PublicCertificate,
        r#"SELECT payload AS "payload!", payload_sha256 AS "payload_sha256!",
                  signature AS "signature!", key_id AS "key_id!", issued_at AS "issued_at!"
           FROM app.certificate_public($1)"#,
        id
    )
    .fetch_optional(conn)
    .await
}
