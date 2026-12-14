//! Repository scan policy: `.shipgateignore` at the repository root.
//!
//! Two kinds of lines, everything else is a comment or an error:
//!
//! ```text
//! # Test fixtures that are vulnerable on purpose.
//! exclude fixtures/vulnerable-app/**
//! # Listed in Cargo.lock through an optional sqlx driver that is never compiled.
//! accept CVE-2023-49092 rsa is only reachable through sqlx-mysql, which is not enabled
//! ```
//!
//! * `exclude <glob>`: findings whose file lies under the glob are not scored.
//!   Findings without a file (live URL checks) are never excluded.
//! * `accept <advisory-id> <reason>`: a dependency finding is not scored when
//!   every advisory it lists is accepted. A reason of 10+ characters is
//!   required so the exception explains itself.
//!
//! Nothing is hidden: every rule is disclosed on the Full Audit (check 19)
//! and each excluded or accepted finding is counted in the live log.

use std::fmt::Write as _;

use crate::engine::types::{CheckResult, FindingDraft};

pub const FILE_NAME: &str = ".shipgateignore";
const MAX_RULES: usize = 50;
const MIN_REASON: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accept {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub excludes: Vec<String>,
    pub accepts: Vec<Accept>,
    /// Lines that were not understood (by number), reported, never applied.
    pub rejected: Vec<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub excluded: usize,
    pub accepted: usize,
}

fn valid_glob(g: &str) -> bool {
    !g.is_empty()
        && g.len() <= 200
        && !g.starts_with('/')
        && !g.split('/').any(|s| s == "..")
        // A pattern that matches every file would silently turn the scan off.
        && !g.split('/').all(|s| s == "**" || s == "*" || s.is_empty())
        && g.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_id(id: &str) -> bool {
    (3..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

impl Policy {
    pub fn parse(text: &str) -> Self {
        let mut p = Policy::default();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (verb, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let rest = rest.trim();
            let ok = match verb {
                "exclude" if valid_glob(rest) && p.excludes.len() < MAX_RULES => {
                    p.excludes.push(rest.trim_start_matches("./").to_string());
                    true
                }
                "accept" => match rest.split_once(char::is_whitespace) {
                    Some((id, reason))
                        if valid_id(id)
                            && reason.trim().chars().count() >= MIN_REASON
                            && p.accepts.len() < MAX_RULES =>
                    {
                        let reason: String = reason.trim().chars().take(300).collect();
                        p.accepts.push(Accept {
                            id: id.to_ascii_uppercase(),
                            reason,
                        });
                        true
                    }
                    _ => false,
                },
                _ => false,
            };
            if !ok {
                p.rejected.push(format!("line {}", n + 1));
            }
        }
        p
    }

    pub fn is_empty(&self) -> bool {
        self.excludes.is_empty() && self.accepts.is_empty() && self.rejected.is_empty()
    }

    pub fn excludes_path(&self, path: &str) -> bool {
        let path = path.trim_start_matches("./");
        self.excludes.iter().any(|g| glob_match(g, path))
    }

    fn accepted(&self, id: &serde_json::Value) -> bool {
        id.as_str()
            .is_some_and(|id| self.accepts.iter().any(|a| a.id.eq_ignore_ascii_case(id)))
    }

    /// A dependency finding is accepted when every vulnerability it lists is
    /// accepted under one of its ids or aliases (RUSTSEC, GHSA or CVE).
    fn accepts_finding(&self, f: &FindingDraft) -> bool {
        if let Some(groups) = f.proof.get("advisory_aliases").and_then(|a| a.as_array()) {
            return !groups.is_empty()
                && groups.iter().all(|g| {
                    g.as_array()
                        .is_some_and(|ids| ids.iter().any(|id| self.accepted(id)))
                });
        }
        let Some(ids) = f.proof.get("advisories").and_then(|a| a.as_array()) else {
            return false;
        };
        !ids.is_empty() && ids.iter().all(|id| self.accepted(id))
    }

    /// Removes excluded and accepted findings from one check's result.
    pub fn apply(&self, r: &mut CheckResult) -> Applied {
        let mut applied = Applied::default();
        if self.excludes.is_empty() && self.accepts.is_empty() {
            return applied;
        }
        r.findings.retain(|f| {
            if f.file_path
                .as_deref()
                .is_some_and(|p| self.excludes_path(p))
            {
                applied.excluded += 1;
                false
            } else if self.accepts_finding(f) {
                applied.accepted += 1;
                false
            } else {
                true
            }
        });
        if applied.excluded > 0 {
            r.log(format!(
                "[policy] {} finding(s) in paths excluded by {FILE_NAME} were not scored",
                applied.excluded
            ));
        }
        if applied.accepted > 0 {
            r.log(format!(
                "[policy] {} dependency finding(s) with advisories accepted in {FILE_NAME} were not scored",
                applied.accepted
            ));
        }
        applied
    }

    /// Plain-text disclosure for the Full Audit report.
    pub fn disclosure(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut s = format!("This repository's {FILE_NAME} changed what was scored.");
        if !self.excludes.is_empty() {
            let _ = write!(s, " Paths not scored: {}.", self.excludes.join(", "));
        }
        for a in &self.accepts {
            let _ = write!(
                s,
                " Accepted advisory {}: {}.",
                a.id,
                a.reason.trim_end_matches('.')
            );
        }
        if !self.rejected.is_empty() {
            let _ = write!(
                s,
                " Ignored invalid {FILE_NAME} entries ({}).",
                self.rejected.join(", ")
            );
        }
        Some(s)
    }
}

/// Glob over `/`-separated paths: `**` matches any number of segments, `*`
/// any run of characters inside one segment, `?` one character. A pattern
/// without `/` matches that name at any depth (like `.gitignore`).
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = if pattern.contains('/') {
        pattern.trim_end_matches('/').split('/').collect()
    } else {
        vec!["**", pattern]
    };
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // A directory pattern also covers everything below it.
    match_segments(&pat, &segs) || {
        let mut with_tail = pat.clone();
        with_tail.push("**");
        match_segments(&with_tail, &segs)
    }
}

fn match_segments(pat: &[&str], segs: &[&str]) -> bool {
    match pat.split_first() {
        None => segs.is_empty(),
        Some((&"**", rest)) => (0..=segs.len()).any(|i| match_segments(rest, &segs[i..])),
        Some((p, rest)) => {
            !segs.is_empty()
                && match_one(p.as_bytes(), segs[0].as_bytes())
                && match_segments(rest, &segs[1..])
        }
    }
}

fn match_one(p: &[u8], s: &[u8]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| match_one(rest, &s[i..])),
        Some((b'?', rest)) => !s.is_empty() && match_one(rest, &s[1..]),
        Some((c, rest)) => s.first() == Some(c) && match_one(rest, &s[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::types::{CheckKey, Severity, Status};
    use serde_json::json;

    #[test]
    fn globs_match_like_gitignore() {
        assert!(glob_match("fixtures/**", "fixtures/a/b.js"));
        assert!(glob_match("fixtures", "fixtures/a/b.js"));
        assert!(glob_match(
            "fixtures/vulnerable-app/**",
            "fixtures/vulnerable-app/x.js"
        ));
        assert!(!glob_match("fixtures/**", "apps/fixtures.rs"));
        assert!(glob_match("*.snap", "a/b/c.snap"));
        assert!(glob_match("apps/*/tests/**", "apps/api/tests/x.rs"));
        assert!(!glob_match("apps/*/tests/**", "apps/api/src/tests.rs"));
        assert!(glob_match("a?c", "x/abc"));
    }

    #[test]
    fn parse_keeps_valid_rules_and_reports_the_rest() {
        let p = Policy::parse(
            "# c\nexclude fixtures/**\nexclude **\nexclude ../etc\naccept CVE-2023-49092 not compiled into the binary\naccept GHSA-1 short\nbogus line\n",
        );
        assert_eq!(p.excludes, vec!["fixtures/**"]);
        assert_eq!(p.accepts.len(), 1);
        assert_eq!(p.accepts[0].id, "CVE-2023-49092");
        assert_eq!(p.rejected, vec!["line 3", "line 4", "line 6", "line 7"]);
        let d = p.disclosure().unwrap();
        assert!(d.contains("fixtures/**") && d.contains("CVE-2023-49092") && d.contains("line 7"));
    }

    #[test]
    fn accepts_match_any_alias_of_every_vulnerability() {
        let p = Policy::parse(
            "accept RUSTSEC-2023-0071 never compiled into the binary\naccept CVE-2026-21895 never compiled into the binary\n",
        );
        let f = |groups: serde_json::Value| {
            let mut d =
                FindingDraft::new(CheckKey::Dependencies, Status::Fail, Severity::Medium, "t");
            d.proof = json!({ "advisories": ["GHSA-c38w-74pg-36hr"], "advisory_aliases": groups });
            d
        };
        let mut r = CheckResult {
            findings: vec![
                // Both flaws accepted, each under an alias other than its shown id.
                f(json!([
                    ["CVE-2023-49092", "GHSA-c38w-74pg-36hr", "RUSTSEC-2023-0071"],
                    ["CVE-2026-21895", "GHSA-9c48-w39g-hm26"]
                ])),
                // A second flaw that is not accepted keeps the finding.
                f(json!([["RUSTSEC-2023-0071"], ["GHSA-new-flaw"]])),
                f(json!([])),
            ],
            ..Default::default()
        };
        assert_eq!(p.apply(&mut r).accepted, 1);
        assert_eq!(r.findings.len(), 2);
    }

    #[test]
    fn apply_drops_excluded_paths_and_fully_accepted_advisories_only() {
        let p = Policy::parse("exclude fixtures/**\naccept CVE-1 reason long enough here\n");
        let f = |path: Option<&str>, adv: serde_json::Value| {
            let mut d =
                FindingDraft::new(CheckKey::Dependencies, Status::Fail, Severity::High, "t");
            d.file_path = path.map(String::from);
            d.proof = json!({ "advisories": adv });
            d
        };
        let mut r = CheckResult {
            findings: vec![
                f(Some("fixtures/app/package-lock.json"), json!(["CVE-9"])),
                f(Some("Cargo.lock"), json!(["CVE-1"])),
                f(Some("Cargo.lock"), json!(["CVE-1", "CVE-2"])),
                f(None, json!([])),
            ],
            ..Default::default()
        };
        let a = p.apply(&mut r);
        assert_eq!(
            a,
            Applied {
                excluded: 1,
                accepted: 1
            }
        );
        assert_eq!(
            r.findings.len(),
            2,
            "partly accepted and live findings stay"
        );
        assert_eq!(r.telemetry.len(), 2);
    }

    #[test]
    fn no_policy_changes_nothing() {
        let p = Policy::parse("");
        assert!(p.is_empty() && p.disclosure().is_none());
    }
}
