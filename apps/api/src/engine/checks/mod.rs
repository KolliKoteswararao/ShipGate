//! The 19 checks. Each one combines whichever evidence sources this scan has
//! (static repo scanners, live probes, the auth simulator) and returns
//! normalized findings. A check with no usable source is `skipped` with a
//! reason; it is never reported as a pass.

mod access;
mod code;
mod deps;
mod secrets;
mod web;

use serde_json::json;

use super::orchestrator::ScanCtx;
use super::scanners::RuleHit;
use super::scoring::ScoreCard;
use super::types::{CheckKey, CheckResult, FindingDraft, Severity, Status};

pub async fn run(key: CheckKey, ctx: &ScanCtx) -> CheckResult {
    match key {
        CheckKey::ApiKeys => secrets::api_keys(ctx).await,
        CheckKey::EnvVars => secrets::env_vars(ctx).await,
        CheckKey::GitSecrets => secrets::git_secrets(ctx).await,
        CheckKey::AdminRoutes => code::admin_routes(ctx).await,
        CheckKey::Authentication => code::authentication(ctx).await,
        CheckKey::FormSanitization => code::rules_only(ctx, key).await,
        CheckKey::XssProtection => code::xss(ctx).await,
        CheckKey::ApiEndpoints => code::api_endpoints(ctx).await,
        CheckKey::DatabaseSecurity => code::rules_only(ctx, key).await,
        CheckKey::PasswordHashing => code::rules_only(ctx, key).await,
        CheckKey::AccessControl => access::access_control(ctx).await,
        CheckKey::RateLimiting => web::rate_limiting(ctx).await,
        CheckKey::CorsSettings => web::cors(ctx).await,
        CheckKey::SecurityHeaders => web::security_headers(ctx).await,
        CheckKey::DebugMode => web::debug_mode(ctx).await,
        CheckKey::ExposedFiles => web::exposed_files(ctx).await,
        CheckKey::Dependencies => deps::dependencies(ctx).await,
        CheckKey::UnusedBloat => deps::unused_bloat(ctx).await,
        CheckKey::FullAudit => CheckResult::skipped("computed after all other checks"),
    }
}

/// Tracks which evidence sources a check actually used, so "nothing ran" is
/// reported as skipped instead of a false pass.
#[derive(Default)]
pub(crate) struct Sources {
    ran: Vec<&'static str>,
    failed: Vec<String>,
}

impl Sources {
    pub fn ran(&mut self, s: &'static str) {
        self.ran.push(s);
    }
    pub fn failed(&mut self, s: &'static str, why: &str) {
        tracing::warn!(
            source = s,
            reason = why,
            "check evidence source unavailable"
        );
        self.failed.push(format!("{s}: {why}"));
    }
    pub fn finish(self, mut r: CheckResult, missing: &str) -> CheckResult {
        for f in &self.failed {
            r.log(format!("source unavailable: {f}"));
        }
        if self.ran.is_empty() {
            let reason = if self.failed.is_empty() {
                missing.to_string()
            } else {
                format!("{missing} ({})", self.failed.join("; "))
            };
            r.skipped = Some(reason);
        }
        r
    }
}

/// Converts opengrep hits tagged for `key` into findings. High-confidence
/// rules fail the check; medium-confidence rules are advisory warnings.
pub(crate) fn rule_findings(hits: &[RuleHit], key: CheckKey) -> Vec<FindingDraft> {
    let mut seen = std::collections::BTreeSet::new();
    hits.iter()
        .filter(|h| h.check == key.key())
        // Two rules (or two patterns of one rule) on the same line with the
        // same message are one finding.
        .filter(|h| seen.insert((h.message.clone(), h.path.clone(), h.line_start)))
        .map(|h| {
            let title = h.message.split(". ").next().unwrap_or(&h.message).trim_end_matches('.');
            let base = if h.high_confidence {
                FindingDraft::fail(key, h.severity, title)
            } else {
                FindingDraft::warn(key, h.severity, title)
            };
            base.impact(h.message.clone())
                .fix(h.remediation.clone())
                .at(h.path.clone(), Some(h.line_start), Some(h.line_end))
                .proof(json!({ "source": "opengrep", "rule": h.rule_id, "file": h.path, "line": h.line_start }))
        })
        .collect()
}

/// Runs the shared opengrep artifact for `key` and records the source.
pub(crate) async fn add_rules(
    ctx: &ScanCtx,
    key: CheckKey,
    r: &mut CheckResult,
    src: &mut Sources,
) {
    if !ctx.has_repo() {
        return;
    }
    match ctx.opengrep().await {
        Ok(hits) => {
            src.ran("opengrep");
            let f = rule_findings(&hits, key);
            ctx.log(
                key,
                format!("opengrep: {} rule match(es) for this check", f.len()),
            )
            .await;
            r.findings.extend(f);
        }
        Err(e) => {
            ctx.log(key, format!("opengrep unavailable: {e}")).await;
            src.failed("opengrep", &e);
        }
    }
}

/// Check 19: aggregate Ship-Readiness verdict.
pub fn full_audit(card: &ScoreCard, rows: &[(String, String)]) -> FindingDraft {
    let skipped = rows.iter().filter(|(s, _)| s == "skipped").count();
    let warns = rows.iter().filter(|(s, _)| s == "warn").count();
    let (status, title, impact) = if card.launch_blocked {
        (
            Status::Fail,
            format!("Launch blocked: score {} ({}), {} critical issue(s)", card.score, card.grade, card.critical_count),
            "At least one critical vulnerability is open. Shipping now risks a data breach, account takeover or a large cloud bill.".to_string(),
        )
    } else if card.high_count > 0 || card.score < 75 {
        (
            Status::Warn,
            format!("Ship with caution: score {} ({})", card.score, card.grade),
            "No critical issues, but high-severity problems remain. Fix them before real users arrive.".to_string(),
        )
    } else {
        (
            Status::Pass,
            format!("Ready to ship: score {} ({})", card.score, card.grade),
            "No critical or high-severity issues were found by the 18 checks that ran.".to_string(),
        )
    };
    // Severity Info: the verdict itself never deducts points (no double counting).
    FindingDraft::new(CheckKey::FullAudit, status, Severity::Info, title)
        .impact(impact)
        .fix("Fix critical findings first, then high. Re-verify each fix from its finding to update the score.")
        .proof(json!({
            "score": card.score,
            "grade": card.grade,
            "launch_blocked": card.launch_blocked,
            "critical": card.critical_count,
            "high": card.high_count,
            "medium": card.medium_count,
            "low": card.low_count,
            "warnings": warns,
            "skipped_checks": skipped,
        }))
}
