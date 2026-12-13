//! Entitlements, plan tiers and webhook idempotency against the real
//! database, as the least-privilege `shipgate_app` role. Like the RLS suite,
//! these fail (never skip) when DATABASE_URL is not set.

use shipgate_api::billing::{EntitlementChange, Sku};
use shipgate_api::db::queries::{billing, orgs};
use shipgate_api::db::{assert_least_privilege, with_tenant_tx, TenantCtx};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must point to the migrated ShipGate database as role shipgate_app");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    assert_least_privilege(&pool)
        .await
        .expect("tests must run as shipgate_app");
    pool
}

fn uniq(prefix: &str) -> String {
    format!("{prefix}-{}", &Uuid::new_v4().simple().to_string()[..12])
}

struct Tenant {
    user: Uuid,
    org: Uuid,
}

async fn new_tenant(pool: &PgPool, label: &str) -> Tenant {
    let email = format!("{}@billing-test.shipgate.dev", uniq(label));
    let user = sqlx::query_scalar!(
        r#"INSERT INTO users (email) VALUES (($1::text)::citext) RETURNING id"#,
        email
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let slug = uniq(&format!("org-{label}"));
    let org = with_tenant_tx(pool, TenantCtx::user(user), |c| {
        Box::pin(async move { orgs::create(&mut *c, "Billing Org", &slug).await })
    })
    .await
    .unwrap();
    Tenant { user, org }
}

async fn new_project(pool: &PgPool, t: &Tenant) -> Uuid {
    let (org, slug) = (t.org, uniq("proj"));
    with_tenant_tx(pool, TenantCtx::org(t.user, t.org), |c| {
        Box::pin(async move {
            sqlx::query_scalar!(
                "INSERT INTO projects (org_id, name, slug) VALUES ($1, 'Paid Project', $2) RETURNING id",
                org,
                slug
            )
            .fetch_one(&mut *c)
            .await
        })
    })
    .await
    .unwrap()
}

async fn cleanup(pool: &PgPool, tenants: &[&Tenant]) {
    for t in tenants {
        let org = t.org;
        let _ = with_tenant_tx(pool, TenantCtx::org(t.user, t.org), |c| {
            Box::pin(async move {
                sqlx::query!("DELETE FROM organizations WHERE id = $1", org)
                    .execute(&mut *c)
                    .await
            })
        })
        .await;
        let _ = sqlx::query!("DELETE FROM users WHERE id = $1", t.user)
            .execute(pool)
            .await;
    }
}

/// What the webhook handler does: one plain transaction, no tenant context.
async fn apply(
    pool: &PgPool,
    provider: &str,
    c: &EntitlementChange,
) -> Result<String, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let tier = billing::apply_entitlement(&mut tx, provider, c).await?;
    tx.commit().await?;
    Ok(tier)
}

async fn covering(pool: &PgPool, t: &Tenant, project: Option<Uuid>) -> Option<String> {
    let org = t.org;
    with_tenant_tx(pool, TenantCtx::org(t.user, t.org), |c| {
        Box::pin(async move { billing::covering_kind(&mut *c, org, project).await })
    })
    .await
    .unwrap()
}

async fn tier(pool: &PgPool, t: &Tenant) -> (String, String) {
    let org = t.org;
    with_tenant_tx(pool, TenantCtx::org(t.user, t.org), |c| {
        Box::pin(async move {
            let live = billing::effective_tier(&mut *c, org).await?;
            let stored =
                sqlx::query_scalar!("SELECT plan_tier FROM organizations WHERE id = $1", org)
                    .fetch_one(&mut *c)
                    .await?;
            Ok::<_, sqlx::Error>((live, stored))
        })
    })
    .await
    .unwrap()
}

fn change(
    org: Uuid,
    project: Option<Uuid>,
    sku: Sku,
    r: &str,
    active: bool,
    until: OffsetDateTime,
) -> EntitlementChange {
    EntitlementChange {
        org_id: org,
        project_id: project,
        sku,
        provider_ref: r.to_string(),
        active,
        valid_until: until,
        customer_id: Some(format!("cus_{}", &r[r.len() - 8..])),
    }
}

#[tokio::test]
async fn audit_pass_unlocks_exactly_one_project_immediately() {
    let pool = pool().await;
    let a = new_tenant(&pool, "pass").await;
    let p1 = new_project(&pool, &a).await;
    let p2 = new_project(&pool, &a).await;
    assert_eq!(
        covering(&pool, &a, Some(p1)).await,
        None,
        "free plan covers nothing"
    );

    let r = uniq("cs_test");
    let until = OffsetDateTime::now_utc() + Duration::days(30);
    let t = apply(
        &pool,
        "stripe",
        &change(a.org, Some(p1), Sku::AuditPass, &r, true, until),
    )
    .await
    .unwrap();
    assert_eq!(t, "free", "an Audit Pass is per project, not a plan tier");

    assert_eq!(
        covering(&pool, &a, Some(p1)).await.as_deref(),
        Some("audit_pass")
    );
    assert_eq!(
        covering(&pool, &a, Some(p2)).await,
        None,
        "the pass covers only its project"
    );

    // A replayed, older event can never shorten the pass.
    apply(
        &pool,
        "stripe",
        &change(
            a.org,
            Some(p1),
            Sku::AuditPass,
            &r,
            true,
            until - Duration::days(29),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        covering(&pool, &a, Some(p1)).await.as_deref(),
        Some("audit_pass")
    );

    // A refund/deactivation ends it.
    apply(
        &pool,
        "stripe",
        &change(
            a.org,
            Some(p1),
            Sku::AuditPass,
            &r,
            false,
            OffsetDateTime::now_utc(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(covering(&pool, &a, Some(p1)).await, None);
    cleanup(&pool, &[&a]).await;
}

#[tokio::test]
async fn subscriptions_set_the_tier_and_lapse_on_cancel() {
    let pool = pool().await;
    let a = new_tenant(&pool, "sub").await;
    let p = new_project(&pool, &a).await;
    let r = uniq("sub_test");
    let until = OffsetDateTime::now_utc() + Duration::days(32);

    let t = apply(
        &pool,
        "razorpay",
        &change(a.org, None, Sku::AgencyMonthly, &r, true, until),
    )
    .await
    .unwrap();
    assert_eq!(t, "agency");
    assert_eq!(tier(&pool, &a).await, ("agency".into(), "agency".into()));
    assert_eq!(
        covering(&pool, &a, Some(p)).await.as_deref(),
        Some("agency_sub"),
        "subscriptions cover every project"
    );

    let t = apply(
        &pool,
        "razorpay",
        &change(
            a.org,
            None,
            Sku::AgencyMonthly,
            &r,
            false,
            OffsetDateTime::now_utc(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(t, "free");
    assert_eq!(tier(&pool, &a).await, ("free".into(), "free".into()));
    cleanup(&pool, &[&a]).await;
}

#[tokio::test]
async fn provider_refs_never_rebind_and_passes_never_cross_orgs() {
    let pool = pool().await;
    let a = new_tenant(&pool, "ra").await;
    let b = new_tenant(&pool, "rb").await;
    let pa = new_project(&pool, &a).await;
    let pb = new_project(&pool, &b).await;
    let until = OffsetDateTime::now_utc() + Duration::days(30);

    let r = uniq("sub_bind");
    apply(
        &pool,
        "stripe",
        &change(a.org, None, Sku::SoloMonthly, &r, true, until),
    )
    .await
    .unwrap();
    // The same subscription id can not be moved to org B, nor up to Agency.
    assert!(apply(
        &pool,
        "stripe",
        &change(b.org, None, Sku::SoloMonthly, &r, true, until)
    )
    .await
    .is_err());
    assert!(apply(
        &pool,
        "stripe",
        &change(a.org, None, Sku::AgencyMonthly, &r, true, until)
    )
    .await
    .is_err());
    assert_eq!(tier(&pool, &b).await.0, "free");

    // A pass for org A naming org B's project is refused.
    let r2 = uniq("cs_cross");
    assert!(apply(
        &pool,
        "stripe",
        &change(a.org, Some(pb), Sku::AuditPass, &r2, true, until)
    )
    .await
    .is_err());
    // Pass without a project, or subscription with one: refused.
    assert!(apply(
        &pool,
        "stripe",
        &change(a.org, None, Sku::AuditPass, &uniq("cs_nopr"), true, until)
    )
    .await
    .is_err());
    assert!(apply(
        &pool,
        "stripe",
        &change(
            a.org,
            Some(pa),
            Sku::SoloMonthly,
            &uniq("sub_proj"),
            true,
            until
        )
    )
    .await
    .is_err());

    // Tenant B can not read A's entitlements.
    let org_a = a.org;
    let seen = with_tenant_tx(&pool, TenantCtx::org(b.user, b.org), |c| {
        Box::pin(async move { billing::list(&mut *c, org_a).await })
    })
    .await
    .unwrap();
    assert!(seen.is_empty());
    cleanup(&pool, &[&a, &b]).await;
}

#[tokio::test]
async fn app_role_cannot_grant_itself_an_entitlement() {
    let pool = pool().await;
    let a = new_tenant(&pool, "self").await;
    let org = a.org;
    let direct = with_tenant_tx(&pool, TenantCtx::org(a.user, a.org), |c| {
        Box::pin(async move {
            sqlx::query!(
                "INSERT INTO entitlements (org_id, kind, provider, provider_ref, active, valid_until)
                 VALUES ($1, 'agency_sub', 'stripe', 'sub_forged0001', true, now() + interval '1 year')",
                org
            )
            .execute(&mut *c)
            .await
        })
    })
    .await;
    assert!(
        direct.is_err(),
        "direct INSERT must be refused for shipgate_app"
    );
    let bump = with_tenant_tx(&pool, TenantCtx::org(a.user, a.org), |c| {
        Box::pin(async move {
            sqlx::query!(
                "UPDATE organizations SET plan_tier = 'agency' WHERE id = $1",
                org
            )
            .execute(&mut *c)
            .await
        })
    })
    .await;
    // Either refused outright or, if the column is writable by owners, the
    // effective tier still comes from entitlements and stays free.
    if bump.is_ok() {
        assert_eq!(tier(&pool, &a).await.0, "free");
    }
    cleanup(&pool, &[&a]).await;
}

#[tokio::test]
async fn webhook_events_are_recorded_once() {
    let pool = pool().await;
    let id = uniq("evt_test");
    let mut c = pool.acquire().await.unwrap();
    assert!(!billing::webhook_seen(&mut c, &id).await.unwrap());
    assert!(billing::record_webhook(&mut c, "stripe", &id, "hash1")
        .await
        .unwrap());
    assert!(
        !billing::record_webhook(&mut c, "stripe", &id, "hash2")
            .await
            .unwrap(),
        "a retry is a duplicate"
    );
    assert!(billing::webhook_seen(&mut c, &id).await.unwrap());
}
