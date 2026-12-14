//! Check 5: access control (BOLA / IDOR / Supabase RLS), from the isolated
//! 2-user Playwright simulation plus RLS / client-side-auth source rules.

use serde_json::json;

use super::{add_rules, ScanCtx, Sources};
use crate::engine::types::{CheckKey, CheckResult, FindingDraft, Severity};

pub async fn access_control(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::AccessControl;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    add_rules(ctx, key, &mut r, &mut src).await;

    if let Ok(ws) = ctx.workspace().await {
        for t in &ws.inventory.supabase_tables_without_rls {
            r.findings.push(
                FindingDraft::fail(
                    key,
                    Severity::Critical,
                    format!("Supabase table `{}` never gets Row-Level Security", t.table),
                )
                .impact("No migration enables Row-Level Security on this table, so anyone holding the public anon key (every visitor of the app) can read and change every row through the Supabase API.")
                .fix(format!("Add a migration with ALTER TABLE {} ENABLE ROW LEVEL SECURITY; and owner-scoped policies, e.g. CREATE POLICY own_rows ON {} USING (auth.uid() = user_id);", t.table, t.table))
                .at(&t.file, Some(t.line), None)
                .proof(json!({ "source": "inventory", "table": t.table, "checked": "every file in supabase/migrations" })),
            );
        }
    }

    if ctx.has_url() {
        match ctx.auth_sim().await {
            Ok(rep) => {
                src.ran("auth-sim");
                for s in &rep.steps {
                    ctx.log(
                        key,
                        format!("step {} {}: {} ({})", s.step, s.name, s.status, s.detail),
                    )
                    .await;
                }
                for f in &rep.findings {
                    let sev = Severity::parse(&f.severity).unwrap_or(Severity::High);
                    let (title, impact, fix) = match f.kind.as_str() {
                        "bola_cross_user" => (
                            format!("User B can read User A's data at {} {}", f.method, f.path),
                            "Any logged-in user can read other users' records just by changing an id in the URL (BOLA / IDOR).",
                            "Scope every query to the session user on the server (WHERE owner_id = session.user_id) or enforce it with RLS; return 404 for other users' ids.",
                        ),
                        "bola_cross_user_write" => (
                            format!("User B can modify User A's record via {} {}", f.method, f.path),
                            "Any logged-in user can change other users' data.",
                            "Check ownership on the server before every update/delete, or enforce it with RLS policies.",
                        ),
                        "unauthenticated_resource" => (
                            format!("Private data readable with no login at {} {}", f.method, f.path),
                            "Anyone on the internet can read this user's data without an account.",
                            "Require an authenticated session on this endpoint and scope the query to the session user.",
                        ),
                        "supabase_anon_read" => (
                            format!("Supabase table readable with the public anon key ({})", f.path),
                            "Row-Level Security is off or too permissive: anyone holding the public anon key (every visitor) can read this table.",
                            "ALTER TABLE ... ENABLE ROW LEVEL SECURITY and add owner-scoped policies (USING (auth.uid() = user_id)).",
                        ),
                        _ => continue,
                    };
                    r.findings.push(
                        FindingDraft::fail(key, sev, title)
                            .impact(impact)
                            .fix(fix)
                            .proof(json!({
                                "source": "auth-sim",
                                "kind": f.kind,
                                "method": f.method,
                                "path": f.path,
                                "evidence": f.proof,
                                "resources_tested": rep.resources_tested,
                            })),
                    );
                }
                if !rep.ok {
                    ctx.log(
                        key,
                        "auth simulation could not complete every step (see step log)",
                    )
                    .await;
                }
            }
            Err(e) => {
                ctx.log(key, format!("auth simulation not run: {e}")).await;
                src.failed("auth-sim", &e);
            }
        }
    }
    src.finish(r, "no repository rules or staging test accounts available")
}
