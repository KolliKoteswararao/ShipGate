//! Cross-tenant Row-Level Security isolation tests.
//!
//! Requires a PostgreSQL 16 database with `migrations/0001_initial_schema.sql`
//! applied and `DATABASE_URL` pointing at it **as the `shipgate_app` role**
//! (the same least-privilege role the API uses). These tests deliberately fail
//! — they never silently skip — when the database is not available.

use shipgate_api::db::queries::orgs;
use shipgate_api::db::{assert_least_privilege, with_tenant_tx, TenantCtx};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, sqlx::Error>;

async fn pool(max: u32) -> PgPool {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must point to the migrated ShipGate database as role shipgate_app");
    let pool = PgPoolOptions::new()
        .max_connections(max)
        .connect(&url)
        .await
        .expect("cannot connect to DATABASE_URL");
    assert_least_privilege(&pool)
        .await
        .expect("tests must run as a non-superuser, non-BYPASSRLS role");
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
    let email = format!("{}@rls-test.shipgate.dev", uniq(label));
    let user = sqlx::query_scalar!(
        r#"INSERT INTO users (email) VALUES (($1::text)::citext) RETURNING id"#,
        email
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let slug = uniq(&format!("org-{label}"));
    let org = with_tenant_tx(pool, TenantCtx::user(user), |c| {
        Box::pin(async move { orgs::create(&mut *c, "Test Org", &slug).await })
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
                "INSERT INTO projects (org_id, name, slug) VALUES ($1, 'Secret Project', $2) RETURNING id",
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

async fn count_project(pool: &PgPool, ctx: TenantCtx, project: Uuid) -> i64 {
    with_tenant_tx(pool, ctx, |c| {
        Box::pin(async move {
            sqlx::query_scalar!(
                r#"SELECT count(*) AS "n!" FROM projects WHERE id = $1"#,
                project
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

fn is_rls_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.code().as_deref() == Some("42501"))
}

#[tokio::test]
async fn owner_can_read_own_project() {
    let pool = pool(5).await;
    let a = new_tenant(&pool, "a").await;
    let pa = new_project(&pool, &a).await;
    assert_eq!(
        count_project(&pool, TenantCtx::org(a.user, a.org), pa).await,
        1,
        "positive control"
    );
    cleanup(&pool, &[&a]).await;
}

#[tokio::test]
async fn org_b_cannot_read_org_a_projects() {
    let pool = pool(5).await;
    let (a, b) = (new_tenant(&pool, "a").await, new_tenant(&pool, "b").await);
    let pa = new_project(&pool, &a).await;

    // B in its own org.
    assert_eq!(
        count_project(&pool, TenantCtx::org(b.user, b.org), pa).await,
        0
    );
    // B forging app.current_org_id = Org A (not a member) still sees nothing.
    assert_eq!(
        count_project(&pool, TenantCtx::org(b.user, a.org), pa).await,
        0
    );
    // B with no org selected.
    assert_eq!(count_project(&pool, TenantCtx::user(b.user), pa).await, 0);
    // No context at all (e.g. a handler that forgot with_tenant_tx).
    assert_eq!(count_project(&pool, TenantCtx::default(), pa).await, 0);
    let raw: i64 = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM projects"#)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        raw, 0,
        "queries outside with_tenant_tx must see no tenant rows"
    );

    // Org A row itself is invisible to B.
    let a_org = a.org;
    let seen = with_tenant_tx(&pool, TenantCtx::org(b.user, a.org), |c| {
        Box::pin(async move {
            sqlx::query_scalar!(
                r#"SELECT count(*) AS "n!" FROM organizations WHERE id = $1"#,
                a_org
            )
            .fetch_one(&mut *c)
            .await
        })
    })
    .await
    .unwrap();
    assert_eq!(seen, 0);
    cleanup(&pool, &[&a, &b]).await;
}

#[tokio::test]
async fn org_b_cannot_write_org_a_projects() {
    let pool = pool(5).await;
    let (a, b) = (new_tenant(&pool, "a").await, new_tenant(&pool, "b").await);
    let pa = new_project(&pool, &a).await;

    let (b_user, a_org) = (b.user, a.org);
    let affected: (u64, u64) = with_tenant_tx(&pool, TenantCtx::org(b_user, a_org), |c| {
        Box::pin(async move {
            let u = sqlx::query!("UPDATE projects SET name = 'pwned' WHERE id = $1", pa)
                .execute(&mut *c)
                .await?
                .rows_affected();
            let d = sqlx::query!("DELETE FROM projects WHERE id = $1", pa)
                .execute(&mut *c)
                .await?
                .rows_affected();
            Ok::<_, sqlx::Error>((u, d))
        })
    })
    .await
    .unwrap();
    assert_eq!(affected, (0, 0), "B must not update or delete A's project");

    // B cannot plant a project inside Org A.
    let slug = uniq("evil");
    let err = with_tenant_tx(&pool, TenantCtx::org(b_user, a_org), |c| {
        Box::pin(async move {
            sqlx::query!(
                "INSERT INTO projects (org_id, name, slug) VALUES ($1, 'evil', $2)",
                a_org,
                slug
            )
            .execute(&mut *c)
            .await
            .map(|_| ())
        })
    })
    .await
    .unwrap_err();
    assert!(
        is_rls_violation(&err),
        "expected RLS violation, got {err:?}"
    );

    // Nor add itself as a member of Org A.
    let err = with_tenant_tx(&pool, TenantCtx::org(b_user, a_org), |c| {
        Box::pin(async move {
            sqlx::query!(
                "INSERT INTO org_members (org_id, user_id, role) VALUES ($1, $2, 'owner')",
                a_org,
                b_user
            )
            .execute(&mut *c)
            .await
            .map(|_| ())
        })
    })
    .await
    .unwrap_err();
    assert!(
        is_rls_violation(&err),
        "expected RLS violation, got {err:?}"
    );

    let name: String = with_tenant_tx(&pool, TenantCtx::org(a.user, a.org), |c| {
        Box::pin(async move {
            sqlx::query_scalar!("SELECT name FROM projects WHERE id = $1", pa)
                .fetch_one(&mut *c)
                .await
        })
    })
    .await
    .unwrap();
    assert_eq!(name, "Secret Project");
    cleanup(&pool, &[&a, &b]).await;
}

#[tokio::test]
async fn scans_and_findings_are_tenant_isolated() {
    let pool = pool(5).await;
    let (a, b) = (new_tenant(&pool, "a").await, new_tenant(&pool, "b").await);
    let pa = new_project(&pool, &a).await;

    let a_org = a.org;
    let scan_a = with_tenant_tx(&pool, TenantCtx::org(a.user, a.org), |c| {
        Box::pin(async move {
            let scan: Uuid = sqlx::query_scalar!(
                "INSERT INTO scans (project_id, org_id, target_repo, scan_mode, requested_by) VALUES ($1, $2, 'acme/app', 'full', app.current_user_id()) RETURNING id",
                pa,
                a_org
            )
            .fetch_one(&mut *c)
            .await?;
            sqlx::query!(
                r#"INSERT INTO scan_findings (scan_id, check_number, check_key, status, severity, title,
                                              plain_english_impact, remediation_steps)
                   VALUES ($1, 1, 'api_keys', 'fail', 'critical', 'Leaked key', 'impact', 'rotate')"#,
                scan
            )
            .execute(&mut *c)
            .await?;
            Ok::<_, sqlx::Error>(scan)
        })
    })
    .await
    .unwrap();

    let (b_user, b_org) = (b.user, b.org);
    let seen = with_tenant_tx(&pool, TenantCtx::org(b_user, b_org), |c| {
        Box::pin(async move {
            let s = sqlx::query_scalar!(
                r#"SELECT count(*) AS "n!" FROM scans WHERE id = $1"#,
                scan_a
            )
            .fetch_one(&mut *c)
            .await?;
            let f = sqlx::query_scalar!(
                r#"SELECT count(*) AS "n!" FROM scan_findings WHERE scan_id = $1"#,
                scan_a
            )
            .fetch_one(&mut *c)
            .await?;
            Ok::<_, sqlx::Error>((s, f))
        })
    })
    .await
    .unwrap();
    assert_eq!(seen, (0, 0));

    // B cannot attach a scan in its own org to A's project (org/project trigger).
    let err = with_tenant_tx(&pool, TenantCtx::org(b_user, b_org), |c| {
        Box::pin(async move {
            sqlx::query!(
                "INSERT INTO scans (project_id, org_id, target_repo, scan_mode) VALUES ($1, $2, 'x/y', 'full')",
                pa,
                b_org
            )
            .execute(&mut *c)
            .await
            .map(|_| ())
        })
    })
    .await
    .unwrap_err();
    assert!(is_rls_violation(&err), "expected rejection, got {err:?}");

    // A finding's org_id is forced to its scan's org, whatever the client sends.
    let a_ctx = TenantCtx::org(a.user, a.org);
    let finding_org = with_tenant_tx(&pool, a_ctx, |c| {
        Box::pin(async move {
            sqlx::query_scalar!(
                "SELECT org_id FROM scan_findings WHERE scan_id = $1",
                scan_a
            )
            .fetch_one(&mut *c)
            .await
        })
    })
    .await
    .unwrap();
    assert_eq!(finding_org, Some(a.org));
    cleanup(&pool, &[&a, &b]).await;
}

#[tokio::test]
async fn guest_scans_require_their_exact_capability_id() {
    let pool = pool(5).await;
    let scan_id = Uuid::new_v4();
    with_tenant_tx(&pool, TenantCtx::guest_scan(scan_id), |c| {
        Box::pin(async move {
            sqlx::query!(
                "INSERT INTO scans (id, target_url, scan_mode) VALUES ($1, 'https://example.com', 'guest')",
                scan_id
            )
            .execute(&mut *c)
            .await
            .map(|_| ())
        })
    })
    .await
    .unwrap();

    let visible = |ctx: TenantCtx| {
        let pool = pool.clone();
        async move {
            with_tenant_tx(&pool, ctx, |c| {
                Box::pin(async move {
                    sqlx::query_scalar!(
                        r#"SELECT count(*) AS "n!" FROM scans WHERE id = $1"#,
                        scan_id
                    )
                    .fetch_one(&mut *c)
                    .await
                })
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(visible(TenantCtx::guest_scan(scan_id)).await, 1);
    assert_eq!(visible(TenantCtx::guest_scan(Uuid::new_v4())).await, 0);
    assert_eq!(visible(TenantCtx::default()).await, 0);
    let t = new_tenant(&pool, "c").await;
    assert_eq!(visible(TenantCtx::org(t.user, t.org)).await, 0);

    // A guest context cannot forge a scan for a tenant org.
    let (org, other) = (t.org, Uuid::new_v4());
    let err = with_tenant_tx(&pool, TenantCtx::guest_scan(other), |c| {
        Box::pin(async move {
            sqlx::query!(
                "INSERT INTO scans (id, org_id, target_url, scan_mode) VALUES ($1, $2, 'https://e.com', 'full')",
                other,
                org
            )
            .execute(&mut *c)
            .await
            .map(|_| ())
        })
    })
    .await
    .unwrap_err();
    assert!(
        is_rls_violation(&err),
        "expected RLS violation, got {err:?}"
    );
    cleanup(&pool, &[&t]).await;
}

#[tokio::test]
async fn tenant_settings_never_leak_across_pooled_connections() -> TestResult {
    // One connection only: the next borrower gets the very same session.
    let pool = pool(1).await;
    let a = new_tenant(&pool, "a").await;
    let pa = new_project(&pool, &a).await;
    assert_eq!(
        count_project(&pool, TenantCtx::org(a.user, a.org), pa).await,
        1
    );

    let row = sqlx::query!(
        r#"SELECT coalesce(current_setting('app.current_user_id', true), '') AS "u!",
                  coalesce(current_setting('app.current_org_id', true), '')  AS "o!""#
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(
        (row.u.as_str(), row.o.as_str()),
        ("", ""),
        "settings must vanish at transaction end"
    );
    let n: i64 = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM projects WHERE id = $1"#, pa)
        .fetch_one(&pool)
        .await?;
    assert_eq!(n, 0);

    // Rolled-back transactions also drop the context.
    let res: Result<(), sqlx::Error> = with_tenant_tx(&pool, TenantCtx::org(a.user, a.org), |c| {
        Box::pin(async move {
            sqlx::query!("SELECT 1 AS one").fetch_one(&mut *c).await?;
            Err(sqlx::Error::RowNotFound)
        })
    })
    .await;
    assert!(res.is_err());
    let n: i64 = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM projects WHERE id = $1"#, pa)
        .fetch_one(&pool)
        .await?;
    assert_eq!(n, 0);
    cleanup(&pool, &[&a]).await;
    Ok(())
}

#[tokio::test]
async fn app_role_cannot_read_admin_metrics_or_escalate() {
    let pool = pool(2).await;
    let t = new_tenant(&pool, "d").await;
    let err = with_tenant_tx(&pool, TenantCtx::user(t.user), |c| {
        Box::pin(async move {
            sqlx::query!("SELECT * FROM app.admin_metrics()")
                .fetch_one(&mut *c)
                .await
                .map(|_| ())
        })
    })
    .await
    .unwrap_err();
    assert!(
        is_rls_violation(&err),
        "non-superadmin must be refused, got {err:?}"
    );

    // DDL is runtime-built here on purpose: the point is that it is refused.
    let err = sqlx::query("ALTER TABLE projects DISABLE ROW LEVEL SECURITY")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, sqlx::Error::Database(d) if d.code().as_deref() == Some("42501")),
        "{err:?}"
    );
    let err = sqlx::query("ALTER ROLE shipgate_app BYPASSRLS")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, sqlx::Error::Database(d) if d.code().as_deref() == Some("42501")),
        "{err:?}"
    );
    cleanup(&pool, &[&t]).await;
}

#[tokio::test]
async fn scan_access_helpers_never_leak_other_tenants_scans() {
    use shipgate_api::db::queries::scans as q;
    use shipgate_api::engine::types::{CheckKey, FindingDraft, Severity};

    let pool = pool(4).await;
    let a = new_tenant(&pool, "scan-a").await;
    let b = new_tenant(&pool, "scan-b").await;

    // A tenant scan created through the engine's own query module.
    let tenant_scan = Uuid::new_v4();
    let a_org = a.org;
    with_tenant_tx(&pool, TenantCtx::org(a.user, a.org), move |c| {
        Box::pin(async move {
            q::insert_tenant(
                c,
                tenant_scan,
                a_org,
                None,
                Some("https://example.com/"),
                None,
            )
            .await?;
            let f = FindingDraft::fail(CheckKey::ApiKeys, Severity::Critical, "k")
                .impact("i")
                .fix("f");
            q::insert_finding(c, tenant_scan, &f).await?;
            Ok::<_, sqlx::Error>(())
        })
    })
    .await
    .unwrap();

    // Member of org A resolves it; member of org B gets NULL (not "forbidden").
    let org_for = |user: Uuid| {
        let pool = pool.clone();
        async move {
            with_tenant_tx(&pool, TenantCtx::user(user), move |c| {
                Box::pin(async move { q::org_for_member(c, tenant_scan).await })
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(org_for(a.user).await, Some(a.org));
    assert_eq!(org_for(b.user).await, None);

    // The worker route records who requested it, so RLS can be applied.
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        q::route(&mut conn, tenant_scan).await.unwrap(),
        Some((Some(a.org), Some(a.user)))
    );
    assert!(!q::is_guest(&mut conn, tenant_scan).await.unwrap());
    drop(conn);

    // Org B cannot read it, its findings, or delete them.
    let (b_user, b_org) = (b.user, b.org);
    let (row, findings, deleted) = with_tenant_tx(&pool, TenantCtx::org(b_user, b_org), move |c| {
        Box::pin(async move {
            Ok::<_, sqlx::Error>((
                q::get(c, tenant_scan).await?,
                q::findings(c, tenant_scan).await?,
                q::delete_check(c, tenant_scan, "api_keys").await?,
            ))
        })
    })
    .await
    .unwrap();
    assert!(row.is_none());
    assert!(findings.is_empty());
    assert_eq!(deleted, 0);

    // A guest capability for one scan id never opens a tenant scan.
    let leaked = with_tenant_tx(&pool, TenantCtx::guest_scan(tenant_scan), move |c| {
        Box::pin(async move { q::findings(c, tenant_scan).await })
    })
    .await
    .unwrap();
    assert!(leaked.is_empty());

    // Guest scans: visible only under their own id.
    let g1 = Uuid::new_v4();
    let g2 = Uuid::new_v4();
    for g in [g1, g2] {
        with_tenant_tx(&pool, TenantCtx::guest_scan(g), move |c| {
            Box::pin(async move {
                q::insert_guest(c, g, Some("https://example.com/"), None, "iphash").await
            })
        })
        .await
        .unwrap();
    }
    let cross = with_tenant_tx(&pool, TenantCtx::guest_scan(g1), move |c| {
        Box::pin(async move { q::get(c, g2).await })
    })
    .await
    .unwrap();
    assert!(cross.is_none());
    let mut conn = pool.acquire().await.unwrap();
    assert!(q::is_guest(&mut conn, g1).await.unwrap());
    drop(conn);

    cleanup(&pool, &[&a, &b]).await;
}

#[tokio::test]
async fn dashboard_and_badge_queries_never_leak_other_tenants() {
    use shipgate_api::db::queries::projects as pq;

    let pool = pool(4).await;
    let a = new_tenant(&pool, "dash-a").await;
    let b = new_tenant(&pool, "dash-b").await;
    let project = new_project(&pool, &a).await;

    // Org B, even naming org A's id, sees no projects, no project, no scans.
    let (a_org, b_user, b_org) = (a.org, b.user, b.org);
    let (listed, got, recent, own) =
        with_tenant_tx(&pool, TenantCtx::org(b_user, b_org), move |c| {
            Box::pin(async move {
                Ok::<_, sqlx::Error>((
                    pq::list(c, a_org).await?.len(),
                    pq::get(c, a_org, project).await?.is_some(),
                    pq::recent_scans(c, a_org, 20).await?.len(),
                    pq::list(c, b_org).await?.len(),
                ))
            })
        })
        .await
        .unwrap();
    assert_eq!((listed, got, recent, own), (0, false, 0, 0));

    // Streak inputs over a foreign project id are empty, not leaked.
    let s = with_tenant_tx(&pool, TenantCtx::org(b_user, b_org), move |c| {
        Box::pin(async move { pq::streak(c, &[project]).await })
    })
    .await
    .unwrap();
    assert_eq!(s.critical_blocked, 0);
    assert!(s.first_completed_at.is_none());

    // The owner sees it.
    let (a_user, a_org2) = (a.user, a.org);
    let n = with_tenant_tx(&pool, TenantCtx::org(a_user, a_org2), move |c| {
        Box::pin(async move { pq::list(c, a_org2).await })
    })
    .await
    .unwrap();
    assert_eq!(n.len(), 1);

    // Public badge: visible while badge_public, gone once the owner hides it.
    let slug: String = with_tenant_tx(&pool, TenantCtx::org(a_user, a_org2), move |c| {
        Box::pin(async move {
            sqlx::query_scalar!("SELECT slug FROM projects WHERE id = $1", project)
                .fetch_one(&mut *c)
                .await
        })
    })
    .await
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let badge = pq::public_badge(&mut conn, &slug).await.unwrap().unwrap();
    assert_eq!(badge.project_name, "Secret Project");
    assert!(badge.grade.is_none(), "no scans yet");
    drop(conn);
    with_tenant_tx(&pool, TenantCtx::org(a_user, a_org2), move |c| {
        Box::pin(async move {
            sqlx::query!(
                "UPDATE projects SET badge_public = false WHERE id = $1",
                project
            )
            .execute(&mut *c)
            .await
        })
    })
    .await
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    assert!(pq::public_badge(&mut conn, &slug).await.unwrap().is_none());
    assert!(pq::public_badge(&mut conn, "does-not-exist")
        .await
        .unwrap()
        .is_none());
    drop(conn);

    cleanup(&pool, &[&a, &b]).await;
}

#[tokio::test]
async fn certificates_and_fix_routes_are_tenant_isolated_and_immutable() {
    use shipgate_api::db::queries::{certificates, fixes};

    let pool = pool(5).await;
    let (a, b) = (new_tenant(&pool, "a").await, new_tenant(&pool, "b").await);
    let pa = new_project(&pool, &a).await;
    let (a_user, a_org) = (a.user, a.org);
    let sig = "s".repeat(86);
    let sha = "a".repeat(64);

    let (scan_a, finding_a, cert_a) = {
        let (sig, sha) = (sig.clone(), sha.clone());
        with_tenant_tx(&pool, TenantCtx::org(a_user, a_org), |c| {
            Box::pin(async move {
                let scan: Uuid = sqlx::query_scalar!(
                    "INSERT INTO scans (project_id, org_id, target_repo, scan_mode, requested_by) VALUES ($1, $2, 'acme/app', 'full', app.current_user_id()) RETURNING id",
                    pa,
                    a_org
                )
                .fetch_one(&mut *c)
                .await?;
                let finding: Uuid = sqlx::query_scalar!(
                    r#"INSERT INTO scan_findings (scan_id, check_number, check_key, status, severity, title,
                                                  plain_english_impact, remediation_steps)
                       VALUES ($1, 5, 'access_control', 'fail', 'high', 'IDOR', 'impact', 'fix') RETURNING id"#,
                    scan
                )
                .fetch_one(&mut *c)
                .await?;
                let cert = certificates::insert(
                    &mut *c,
                    Uuid::new_v4(),
                    scan,
                    a_org,
                    &serde_json::json!({"v": 1}),
                    &sha,
                    &sig,
                    "0011223344556677",
                    a_user,
                )
                .await?;
                Ok::<_, sqlx::Error>((scan, finding, cert.id))
            })
        })
        .await
        .unwrap()
    };

    // A member resolves its own finding; another tenant gets nothing.
    let own = with_tenant_tx(&pool, TenantCtx::user(a_user), |c| {
        Box::pin(async move { fixes::route_for_member(&mut *c, finding_a).await })
    })
    .await
    .unwrap();
    assert_eq!(own, Some((scan_a, a_org)));
    let (b_user, b_org) = (b.user, b.org);
    let other = with_tenant_tx(&pool, TenantCtx::user(b_user), |c| {
        Box::pin(async move { fixes::route_for_member(&mut *c, finding_a).await })
    })
    .await
    .unwrap();
    assert_eq!(other, None);

    // B can neither read A's certificate nor A's fix state.
    let seen = with_tenant_tx(&pool, TenantCtx::org(b_user, b_org), |c| {
        Box::pin(async move {
            let certs = sqlx::query_scalar!(
                r#"SELECT count(*) AS "n!" FROM certificates WHERE id = $1"#,
                cert_a
            )
            .fetch_one(&mut *c)
            .await?;
            let view = fixes::view(&mut *c, finding_a).await?;
            let queued = fixes::queue_fix(&mut *c, finding_a, b_user).await?;
            Ok::<_, sqlx::Error>((certs, view.is_none(), queued))
        })
    })
    .await
    .unwrap();
    assert_eq!(seen, (0, true, false));

    // B cannot issue a certificate for A's scan, even naming its own org.
    let err = {
        let (sig, sha) = (sig.clone(), "b".repeat(64));
        with_tenant_tx(&pool, TenantCtx::org(b_user, b_org), |c| {
            Box::pin(async move {
                certificates::insert(
                    &mut *c,
                    Uuid::new_v4(),
                    scan_a,
                    b_org,
                    &serde_json::json!({"v": 1}),
                    &sha,
                    &sig,
                    "0011223344556677",
                    b_user,
                )
                .await
                .map(|_| ())
            })
        })
        .await
        .unwrap_err()
    };
    assert!(is_rls_violation(&err), "expected rejection, got {err:?}");

    // Issued certificates are immutable, even for their own org.
    let err = with_tenant_tx(&pool, TenantCtx::org(a_user, a_org), |c| {
        Box::pin(async move {
            sqlx::query!(
                "UPDATE certificates SET key_id = 'forged' WHERE id = $1",
                cert_a
            )
            .execute(&mut *c)
            .await
            .map(|_| ())
        })
    })
    .await
    .unwrap_err();
    assert!(is_rls_violation(&err), "expected rejection, got {err:?}");

    // The public verify helper serves exactly the signed fields, with no tenant.
    let mut conn = pool.acquire().await.unwrap();
    let public = certificates::public(&mut conn, cert_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(public.signature, sig);
    drop(conn);

    cleanup(&pool, &[&a, &b]).await;
}
