//! Checks 1 (API keys), 2 (ENV hygiene) and 18 (git history secrets).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;

use super::{add_rules, ScanCtx, Sources};
use crate::engine::live::client_secrets;
use crate::engine::types::{CheckKey, CheckResult, FindingDraft, Severity};

pub async fn api_keys(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::ApiKeys;
    let mut r = CheckResult::default();
    let mut src = Sources::default();

    if ctx.has_repo() {
        match ctx.secrets_tree().await {
            Ok(hits) => {
                src.ran("gitleaks");
                ctx.log(
                    key,
                    format!("gitleaks: {} secret(s) in the working tree", hits.len()),
                )
                .await;
                for h in hits.iter() {
                    r.findings.push(
                        FindingDraft::fail(key, Severity::Critical, format!("{} hardcoded in {}", h.description_or_rule(), h.path))
                            .impact("Anyone who can read this repository (or a leaked copy of it) can use this key to act as your app: spend your money, read your data or send email as you.")
                            .fix("Revoke and rotate the key at the provider now, delete it from the code, load it from a server-side environment variable, and keep .env out of git.")
                            .at(h.path.clone(), Some(h.line), None)
                            .proof(json!({ "source": "gitleaks", "rule": h.rule_id, "file": h.path, "line": h.line, "secret_preview": h.preview })),
                    );
                }
            }
            Err(e) => src.failed("gitleaks", &e),
        }
        add_rules(ctx, key, &mut r, &mut src).await;
    }

    if ctx.has_url() {
        if let Some(snap) = ctx.snapshot().await {
            src.ran("live-bundle");
            let hits = client_secrets(&snap.client_code);
            ctx.log(
                key,
                format!(
                    "live: scanned {} client script(s), {} secret pattern(s)",
                    snap.scripts.len(),
                    hits.len()
                ),
            )
            .await;
            for h in hits {
                let draft = if h.critical {
                    FindingDraft::fail(
                        key,
                        Severity::Critical,
                        format!("{} exposed in client-side JavaScript", h.kind),
                    )
                } else {
                    FindingDraft::warn(
                        key,
                        Severity::Medium,
                        format!("{} exposed in client-side JavaScript", h.kind),
                    )
                };
                r.findings.push(
                    draft
                        .impact("Every visitor's browser downloads this key. It can be copied from DevTools in seconds and used against your account.")
                        .fix("Rotate the key, move the call that needs it into a server route, and only ship publishable/anon keys to the browser.")
                        .proof(json!({ "source": "live-bundle", "kind": h.kind, "secret_preview": h.preview, "scripts_scanned": snap.scripts.iter().map(|s| s.path.clone()).collect::<Vec<_>>() })),
                );
            }
        } else {
            src.failed("live", "target did not respond");
        }
    }
    src.finish(r, "no repository or live URL to inspect")
}

pub async fn env_vars(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::EnvVars;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    if ctx.has_repo() {
        match ctx.workspace().await {
            Ok(ws) => {
                src.ran("inventory");
                let inv = &ws.inventory;
                let secret_files: BTreeSet<String> = ctx
                    .secrets_tree()
                    .await
                    .map(|h| h.iter().map(|s| s.path.clone()).collect())
                    .unwrap_or_default();
                for f in &inv.tracked_env_files {
                    let has_secret = secret_files.contains(f);
                    let sev = if has_secret {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    r.findings.push(
                        FindingDraft::fail(key, sev, format!("Environment file {f} is committed to git"))
                            .impact("Env files hold database passwords and API keys. Committed once, they live in git history forever and travel with every clone and fork.")
                            .fix("Rotate every value in the file, `git rm --cached` it, add `.env*` (with `!.env.example`) to .gitignore, and use your host's secret manager.")
                            .at(f.clone(), None, None)
                            .proof(json!({ "source": "inventory", "file": f, "contains_detected_secret": has_secret })),
                    );
                }
                if !inv.gitignore_covers_env {
                    r.findings.push(
                        FindingDraft::fail(key, Severity::Medium, ".gitignore does not exclude .env files")
                            .impact("The next `git add .` will commit your local secrets.")
                            .fix("Add `.env*` and `!.env.example` to .gitignore.")
                            .at(".gitignore", None, None)
                            .proof(json!({ "source": "inventory", "gitignore_present": inv.gitignore_present })),
                    );
                }
                ctx.log(
                    key,
                    format!(
                        "inventory: {} tracked env file(s), gitignore covers env: {}",
                        inv.tracked_env_files.len(),
                        inv.gitignore_covers_env
                    ),
                )
                .await;
            }
            Err(e) => src.failed("inventory", &e),
        }
        add_rules(ctx, key, &mut r, &mut src).await;
    }
    src.finish(r, "env hygiene needs the repository")
}

pub async fn git_secrets(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::GitSecrets;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    if ctx.has_repo() {
        match ctx.secrets_history().await {
            Ok(hist) => {
                src.ran("gitleaks-history");
                let in_tree: BTreeSet<String> = ctx
                    .secrets_tree()
                    .await
                    .map(|h| h.iter().map(|s| s.secret_sha256.clone()).collect())
                    .unwrap_or_default();
                let mut grouped: BTreeMap<String, Vec<_>> = BTreeMap::new();
                for h in hist.iter() {
                    grouped.entry(h.secret_sha256.clone()).or_default().push(h);
                }
                let commits = ctx
                    .workspace()
                    .await
                    .map(|w| w.inventory.commit_count)
                    .unwrap_or(0);
                ctx.log(
                    key,
                    format!(
                        "gitleaks: {} commit(s) on all branches, {} distinct secret(s) in history",
                        commits,
                        grouped.len()
                    ),
                )
                .await;
                for (sha, hits) in grouped {
                    let first = hits[0];
                    let commit_list: Vec<String> =
                        hits.iter().filter_map(|h| h.commit.clone()).collect();
                    let proof = json!({ "source": "gitleaks-history", "rule": first.rule_id, "file": first.path, "line": first.line, "commits": commit_list, "secret_preview": first.preview });
                    if in_tree.contains(&sha) {
                        r.findings.push(
                            FindingDraft::warn(key, Severity::High, format!("{} is in git history and still in the code", first.description_or_rule()))
                                .impact("Deleting it from the code later will not remove it from history; rotation is the only fix. (Scored under Hidden API Keys.)")
                                .fix("Rotate the key first, then remove it from the code; rewrite history only after rotating.")
                                .at(first.path.clone(), Some(first.line), None)
                                .proof(proof),
                        );
                    } else {
                        r.findings.push(
                            FindingDraft::fail(key, Severity::Critical, format!("Deleted {} is still recoverable from git history", first.description_or_rule()))
                                .impact("The file was deleted, but the secret is still inside the repository's history. Anyone with a clone can run `git log -p` and use it.")
                                .fix("Revoke and rotate this credential immediately. Then purge it with git filter-repo or BFG and force-push, and ask collaborators to re-clone.")
                                .at(first.path.clone(), Some(first.line), None)
                                .proof(proof),
                        );
                    }
                }
            }
            Err(e) => src.failed("gitleaks-history", &e),
        }
    }
    src.finish(r, "history scanning needs the repository")
}

trait Describe {
    fn description_or_rule(&self) -> String;
}

impl Describe for crate::engine::scanners::SecretHit {
    /// "stripe-access-token" -> "Stripe access token" (gitleaks rule ids are
    /// short and stable; their descriptions are long sentences).
    fn description_or_rule(&self) -> String {
        let words = self.rule_id.replace(['-', '_'], " ");
        let mut c = words.chars();
        let human = match c.next() {
            Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
            None => "Secret".to_string(),
        };
        let lower = human.to_ascii_lowercase();
        if ["secret", "key", "token", "password", "credential"]
            .iter()
            .any(|w| lower.contains(w))
        {
            human
        } else {
            format!("{human} secret")
        }
    }
}
