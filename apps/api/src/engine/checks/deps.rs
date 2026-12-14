//! Check 13 (vulnerable dependencies + slopsquatting) and 14 (unused bloat).

use std::collections::BTreeSet;

use serde_json::json;

use super::{add_rules, ScanCtx, Sources};
use crate::engine::registry::{is_new, Verdict};
use crate::engine::types::{CheckKey, CheckResult, FindingDraft, Severity};

pub async fn dependencies(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::Dependencies;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    if !ctx.has_repo() {
        return src.finish(r, "dependency scanning needs the repository");
    }

    match ctx.vulns().await {
        Ok(vulns) => {
            src.ran("osv+trivy");
            ctx.log(
                key,
                format!(
                    "osv-scanner + trivy (offline DB): {} known vulnerability record(s)",
                    vulns.len()
                ),
            )
            .await;
            // One finding per vulnerable package version, listing its advisories.
            let mut pkgs: Vec<(String, String)> = vulns
                .iter()
                .map(|v| (v.package.clone(), v.version.clone()))
                .collect();
            pkgs.sort();
            pkgs.dedup();
            for (name, version) in pkgs {
                let mine: Vec<_> = vulns
                    .iter()
                    .filter(|v| v.package == name && v.version == version)
                    .collect();
                let sev = mine
                    .iter()
                    .map(|v| v.severity)
                    .max()
                    .unwrap_or(Severity::Medium);
                // One group per distinct vulnerability: records that share any
                // id or alias (osv GHSA + RUSTSEC, trivy CVE) are the same flaw.
                // Each group is shown by the first id of its first record.
                let mut groups: Vec<(String, BTreeSet<String>)> = Vec::new();
                for v in &mine {
                    let Some(first) = v.ids.first().cloned() else {
                        continue;
                    };
                    let mut rep = first;
                    let mut set: BTreeSet<String> = v.ids.iter().cloned().collect();
                    let mut merged = Vec::new();
                    groups.retain(|(r, other)| {
                        if other.is_disjoint(&set) {
                            true
                        } else {
                            merged.push((r.clone(), other.clone()));
                            false
                        }
                    });
                    if let Some((r, _)) = merged.first() {
                        rep = r.clone();
                    }
                    for (_, other) in merged {
                        set.extend(other);
                    }
                    groups.push((rep, set));
                }
                let ids: BTreeSet<String> = groups.iter().map(|(r, _)| r.clone()).collect();
                let aliases: Vec<Vec<String>> = groups
                    .iter()
                    .map(|(_, g)| g.iter().cloned().collect())
                    .collect();
                let fixed = mine
                    .iter()
                    .filter_map(|v| v.fixed_version.clone())
                    .max_by(|a, b| version_cmp(a, b));
                let sources: BTreeSet<&str> = mine
                    .iter()
                    .flat_map(|v| v.sources.iter().copied())
                    .collect();
                let summary = mine
                    .iter()
                    .max_by_key(|v| v.severity)
                    .map(|v| v.summary.clone())
                    .unwrap_or_default();
                r.findings.push(
                    FindingDraft::fail(key, sev, format!("{name}@{version} has {} known vulnerabilit{}", ids.len(), if ids.len() == 1 { "y" } else { "ies" }))
                        .impact(if summary.is_empty() { "Attackers use public exploits for known library vulnerabilities.".to_string() } else { format!("Most severe: {summary}") })
                        .fix(match &fixed {
                            Some(f) => format!("Upgrade {name} to {f} or later and regenerate the lockfile."),
                            None => format!("No fixed release is listed; replace {name} or isolate its use."),
                        })
                        .at(mine[0].source.clone(), None, None)
                        .proof(json!({ "source": sources, "package": name, "version": version, "advisories": ids, "advisory_aliases": aliases, "fixed_version": fixed })),
                );
            }
        }
        Err(e) => {
            ctx.log(key, format!("vulnerability scanners unavailable: {e}"))
                .await;
            src.failed("osv+trivy", &e);
        }
    }

    match ctx.registry().await {
        Ok(checks) => {
            src.ran("registry-verifier");
            let missing = checks
                .iter()
                .filter(|c| c.verdict == Verdict::Missing)
                .count();
            ctx.log(key, format!("slopsquatting guard: verified {} package name(s) against live registries, {missing} missing", checks.len())).await;
            for c in checks.iter() {
                match c.verdict {
                    Verdict::Missing => r.findings.push(
                        FindingDraft::fail(key, Severity::High, format!("Dependency `{}` does not exist on {}", c.name, c.ecosystem.label()))
                            .impact("This package name was probably invented by an AI assistant. Attackers register such names (slopsquatting): the next install pulls their malware.")
                            .fix(format!("Remove `{}` and use the real package your code needs; never install names you have not verified on the registry.", c.name))
                            .at(c.manifest.clone(), None, None)
                            .proof(json!({ "source": "registry-verifier", "ecosystem": c.ecosystem.label(), "package": c.name, "registry_status": 404 })),
                    ),
                    Verdict::Exists { age_days } if is_new(age_days) => r.findings.push(
                        FindingDraft::warn(key, Severity::Medium, format!("Dependency `{}` was first published {} day(s) ago", c.name, age_days.unwrap_or(0)))
                            .impact("Brand-new packages are a common malware vector, especially names that look like popular libraries.")
                            .fix("Confirm the package and its publisher are the ones you intended before installing.")
                            .at(c.manifest.clone(), None, None)
                            .proof(json!({ "source": "registry-verifier", "ecosystem": c.ecosystem.label(), "package": c.name, "age_days": age_days })),
                    ),
                    _ => {}
                }
            }
        }
        Err(e) => src.failed("registry-verifier", &e),
    }
    // Supply-chain rules: CI workflows and Dockerfiles (OWASP A03:2025).
    add_rules(ctx, key, &mut r, &mut src).await;
    src.finish(r, "no dependency data available")
}

/// Loose semver-ish comparison for picking the highest fixed version.
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse().ok())
            .collect()
    };
    parse(a).cmp(&parse(b))
}

pub async fn unused_bloat(ctx: &ScanCtx) -> CheckResult {
    let key = CheckKey::UnusedBloat;
    let mut r = CheckResult::default();
    let mut src = Sources::default();
    if !ctx.has_repo() {
        return src.finish(r, "bloat analysis needs the repository");
    }
    match ctx.workspace().await {
        Ok(ws) => {
            src.ran("inventory");
            let inv = &ws.inventory;
            for d in &inv.unused_dependencies {
                r.findings.push(
                    FindingDraft::fail(key, Severity::Low, format!("Unused dependency `{}`", d.name))
                        .impact("Every unused package is extra attack surface and install weight, and a future vulnerability you will have to patch for nothing.")
                        .fix(format!("Remove `{}` from {} and regenerate the lockfile.", d.name, d.manifest))
                        .at(d.manifest.clone(), None, None)
                        .proof(json!({ "source": "inventory", "package": d.name, "imports_found": 0 })),
                );
            }
            for route in &inv.demo_routes {
                let seed = route.contains("seed") || route.contains("reset");
                r.findings.push(
                    FindingDraft::fail(key, if seed { Severity::Medium } else { Severity::Low }, format!("Leftover starter/demo route {route}"))
                        .impact(if seed { "A seed/reset endpoint left in production can wipe or overwrite real data if anyone calls it." } else { "Template routes ship code nobody maintains and widen the attack surface." })
                        .fix("Delete the route, or guard it behind an admin check and a development-only flag.")
                        .at(route.clone(), None, None)
                        .proof(json!({ "source": "inventory", "route_file": route })),
                );
            }
            ctx.log(
                key,
                format!(
                    "inventory: {} files, {} unused dependencies, {} demo routes",
                    inv.tracked_file_count,
                    inv.unused_dependencies.len(),
                    inv.demo_routes.len()
                ),
            )
            .await;
        }
        Err(e) => src.failed("inventory", &e),
    }
    src.finish(r, "inventory unavailable")
}
