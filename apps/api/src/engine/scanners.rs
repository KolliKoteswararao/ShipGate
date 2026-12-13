//! Launches each scanner in its sandbox and parses its JSON into typed results.
//! Raw tool output never leaves this module: secrets are hashed or redacted
//! here, and commit author names/emails are dropped.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::docker_sandbox::{self, Net, RunSpec};
use super::types::{redact_secret, Severity};
use crate::config::SandboxConfig;

#[derive(Debug, thiserror::Error)]
pub enum ScannerError {
    #[error("{0} timed out")]
    Timeout(&'static str),
    #[error("{0} failed")]
    Failed(&'static str),
    #[error("{0} produced unreadable output")]
    Parse(&'static str),
    #[error("sandbox: {0}")]
    Sandbox(#[from] docker_sandbox::SandboxError),
}

fn finished(step: &'static str, out: &docker_sandbox::RunOutput) -> Result<(), ScannerError> {
    if out.timed_out {
        return Err(ScannerError::Timeout(step));
    }
    // Scanners use small exit codes (0 clean, 1 findings). `None` means a
    // signal, 125 means Docker could not create the container, 126/127 mean
    // the entrypoint could not run, and 128+N is a kill (137 = OOM). Empty
    // output from any of those must never read as a clean pass.
    match out.exit_code {
        Some(code) if code < 125 => Ok(()),
        _ => Err(ScannerError::Failed(step)),
    }
}

// ---------------------------------------------------------------- opengrep

#[derive(Debug, Clone, Serialize)]
pub struct RuleHit {
    pub rule_id: String,
    pub check: String,
    pub severity: Severity,
    /// "high" findings fail the check; "medium" ones are advisory warnings.
    pub high_confidence: bool,
    pub message: String,
    pub remediation: String,
    pub path: String,
    pub line_start: i32,
    pub line_end: i32,
}

#[derive(Deserialize)]
struct OgOut {
    #[serde(default)]
    results: Vec<OgResult>,
}
#[derive(Deserialize)]
struct OgResult {
    check_id: String,
    path: String,
    start: OgPos,
    end: OgPos,
    extra: OgExtra,
}
#[derive(Deserialize)]
struct OgPos {
    line: i32,
}
#[derive(Deserialize)]
struct OgExtra {
    #[serde(default)]
    message: String,
    #[serde(default)]
    metadata: Value,
}

pub fn parse_opengrep(raw: &[u8]) -> Result<Vec<RuleHit>, ScannerError> {
    let out: OgOut = serde_json::from_slice(raw).map_err(|_| ScannerError::Parse("opengrep"))?;
    let mut hits = Vec::new();
    for r in out.results {
        let md = &r.extra.metadata;
        let Some(check) = md.get("shipgate_check").and_then(Value::as_str) else {
            continue;
        };
        let severity = md
            .get("shipgate_severity")
            .and_then(Value::as_str)
            .and_then(Severity::parse)
            .unwrap_or(Severity::Medium);
        hits.push(RuleHit {
            rule_id: r
                .check_id
                .rsplit('.')
                .next()
                .unwrap_or(&r.check_id)
                .to_string(),
            check: check.to_string(),
            severity,
            high_confidence: md.get("confidence").and_then(Value::as_str) == Some("high"),
            message: r.extra.message.chars().take(400).collect(),
            remediation: md
                .get("remediation")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .chars()
                .take(600)
                .collect(),
            path: strip_repo_prefix(&r.path),
            line_start: r.start.line,
            line_end: r.end.line,
        });
    }
    Ok(hits)
}

pub async fn opengrep(cfg: &SandboxConfig, volume: &str) -> Result<Vec<RuleHit>, ScannerError> {
    let spec = RunSpec::new(
        "opengrep",
        &cfg.scanner_image,
        [
            "opengrep",
            "scan",
            "--config",
            "/opt/shipgate/rules/opengrep",
            "--json",
            "--quiet",
            "--disable-version-check",
            "--no-git-ignore",
            "--exclude",
            "node_modules",
            "--exclude",
            ".git",
            "--timeout",
            "20",
            "--jobs",
            "1",
            "/work/repo",
        ]
        .map(String::from)
        .to_vec(),
        cfg,
    )
    .mount(volume, "/work", true);
    let out = docker_sandbox::run(cfg, spec).await?;
    finished("opengrep", &out)?;
    parse_opengrep(&out.stdout)
}

fn strip_repo_prefix(p: &str) -> String {
    p.trim_start_matches("/work/repo/").to_string()
}

// ---------------------------------------------------------------- gitleaks

#[derive(Debug, Clone, Serialize)]
pub struct SecretHit {
    pub rule_id: String,
    pub description: String,
    pub path: String,
    pub line: i32,
    /// Short commit sha (history scans only).
    pub commit: Option<String>,
    /// Redacted preview: key type prefix only.
    pub preview: String,
    /// sha256 of the secret value; used to correlate history with HEAD.
    #[serde(skip)]
    pub secret_sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GlFinding {
    #[serde(rename = "RuleID")]
    rule_id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    file: String,
    #[serde(default)]
    start_line: i32,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    commit: String,
}

pub fn parse_gitleaks(raw: &[u8]) -> Result<Vec<SecretHit>, ScannerError> {
    let trimmed = String::from_utf8_lossy(raw);
    let trimmed = trimmed.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let items: Vec<GlFinding> =
        serde_json::from_str(trimmed).map_err(|_| ScannerError::Parse("gitleaks"))?;
    Ok(items
        .into_iter()
        .map(|f| SecretHit {
            preview: redact_secret(&f.secret),
            secret_sha256: crate::crypto::hex(&Sha256::digest(f.secret.as_bytes())),
            rule_id: f.rule_id,
            description: f.description.chars().take(200).collect(),
            path: strip_repo_prefix(&f.file),
            line: f.start_line,
            commit: (!f.commit.is_empty()).then(|| f.commit.chars().take(12).collect()),
        })
        .collect())
}

async fn gitleaks(
    cfg: &SandboxConfig,
    volume: &str,
    history: bool,
) -> Result<Vec<SecretHit>, ScannerError> {
    let step = if history {
        "gitleaks-git"
    } else {
        "gitleaks-dir"
    };
    let mut cmd: Vec<String> = vec!["gitleaks".into()];
    if history {
        cmd.extend(["git".into(), "--log-opts=--all".into()]);
    } else {
        cmd.push("dir".into());
    }
    cmd.extend(
        [
            "--config",
            "/opt/shipgate/rules/gitleaks/scan.toml",
            "--report-format",
            "json",
            "--report-path",
            "-",
            "--exit-code",
            "0",
            "--no-banner",
            "--log-level",
            "error",
            "--max-target-megabytes",
            "5",
            "/work/repo",
        ]
        .map(String::from),
    );
    let spec = RunSpec::new(step, &cfg.scanner_image, cmd, cfg).mount(volume, "/work", true);
    let out = docker_sandbox::run(cfg, spec).await?;
    finished(step, &out)?;
    if out.exit_code != Some(0) {
        return Err(ScannerError::Failed(step));
    }
    parse_gitleaks(&out.stdout)
}

pub async fn gitleaks_tree(
    cfg: &SandboxConfig,
    volume: &str,
) -> Result<Vec<SecretHit>, ScannerError> {
    gitleaks(cfg, volume, false).await
}

pub async fn gitleaks_history(
    cfg: &SandboxConfig,
    volume: &str,
) -> Result<Vec<SecretHit>, ScannerError> {
    gitleaks(cfg, volume, true).await
}

// ----------------------------------------------------- osv-scanner + trivy

#[derive(Debug, Clone, Serialize)]
pub struct VulnHit {
    pub package: String,
    pub version: String,
    pub ecosystem: String,
    pub ids: Vec<String>,
    pub severity: Severity,
    pub summary: String,
    pub fixed_version: Option<String>,
    pub source: String,
    pub sources: Vec<&'static str>,
}

pub fn parse_osv(raw: &[u8]) -> Result<Vec<VulnHit>, ScannerError> {
    let v: Value = serde_json::from_slice(raw).map_err(|_| ScannerError::Parse("osv-scanner"))?;
    let mut out = Vec::new();
    for res in v["results"].as_array().into_iter().flatten() {
        let source = strip_repo_prefix(res["source"]["path"].as_str().unwrap_or_default());
        for pkg in res["packages"].as_array().into_iter().flatten() {
            let name = pkg["package"]["name"].as_str().unwrap_or_default();
            let version = pkg["package"]["version"].as_str().unwrap_or_default();
            let eco = pkg["package"]["ecosystem"].as_str().unwrap_or_default();
            // Group max severity per package from osv's grouped CVSS scores.
            let group_max: BTreeMap<String, f64> = pkg["groups"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|g| {
                    let max = g["max_severity"]
                        .as_str()
                        .and_then(|s| s.parse::<f64>().ok())
                        .unwrap_or(0.0);
                    g["ids"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|i| i.as_str().map(|s| (s.to_string(), max)))
                        .collect::<Vec<_>>()
                })
                .collect();
            for vuln in pkg["vulnerabilities"].as_array().into_iter().flatten() {
                let id = vuln["id"].as_str().unwrap_or_default().to_string();
                let mut ids = vec![id.clone()];
                ids.extend(
                    vuln["aliases"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|a| a.as_str().map(String::from)),
                );
                let db_sev = vuln["database_specific"]["severity"]
                    .as_str()
                    .and_then(Severity::parse);
                let cvss = group_max.get(&id).copied().unwrap_or(0.0);
                let severity = if cvss > 0.0 {
                    Severity::from_cvss(cvss)
                } else {
                    db_sev.unwrap_or(Severity::Medium)
                };
                let fixed = vuln["affected"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|a| a["ranges"].as_array().cloned().unwrap_or_default())
                    .flat_map(|r| r["events"].as_array().cloned().unwrap_or_default())
                    .find_map(|e| e["fixed"].as_str().map(String::from));
                out.push(VulnHit {
                    package: name.to_string(),
                    version: version.to_string(),
                    ecosystem: eco.to_string(),
                    ids,
                    severity,
                    summary: vuln["summary"]
                        .as_str()
                        .unwrap_or_default()
                        .chars()
                        .take(300)
                        .collect(),
                    fixed_version: fixed,
                    source: source.clone(),
                    sources: vec!["osv-scanner"],
                });
            }
        }
    }
    Ok(out)
}

pub fn parse_trivy(raw: &[u8]) -> Result<Vec<VulnHit>, ScannerError> {
    let v: Value = serde_json::from_slice(raw).map_err(|_| ScannerError::Parse("trivy"))?;
    let mut out = Vec::new();
    for res in v["Results"].as_array().into_iter().flatten() {
        let source = res["Target"].as_str().unwrap_or_default().to_string();
        for vuln in res["Vulnerabilities"].as_array().into_iter().flatten() {
            out.push(VulnHit {
                package: vuln["PkgName"].as_str().unwrap_or_default().to_string(),
                version: vuln["InstalledVersion"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                ecosystem: res["Type"].as_str().unwrap_or_default().to_string(),
                ids: vec![vuln["VulnerabilityID"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()],
                severity: vuln["Severity"]
                    .as_str()
                    .and_then(Severity::parse)
                    .unwrap_or(Severity::Medium),
                summary: vuln["Title"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .take(300)
                    .collect(),
                fixed_version: vuln["FixedVersion"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                source: source.clone(),
                sources: vec!["trivy"],
            });
        }
    }
    Ok(out)
}

/// Merges osv + trivy hits: one entry per (package, version, vuln), keeping the
/// higher severity and recording both sources.
pub fn merge_vulns(osv: Vec<VulnHit>, trivy: Vec<VulnHit>) -> Vec<VulnHit> {
    let mut merged: Vec<VulnHit> = osv;
    for t in trivy {
        if let Some(existing) = merged.iter_mut().find(|m| {
            m.package == t.package
                && m.version == t.version
                && m.ids.iter().any(|i| t.ids.contains(i))
        }) {
            existing.severity = existing.severity.max(t.severity);
            if !existing.sources.contains(&"trivy") {
                existing.sources.push("trivy");
            }
            if existing.fixed_version.is_none() {
                existing.fixed_version = t.fixed_version;
            }
        } else {
            merged.push(t);
        }
    }
    merged
}

pub async fn osv(cfg: &SandboxConfig, volume: &str) -> Result<Vec<VulnHit>, ScannerError> {
    let spec = RunSpec::new(
        "osv",
        &cfg.scanner_image,
        [
            "osv-scanner",
            "scan",
            "source",
            "--offline-vulnerabilities",
            "--format",
            "json",
            "--recursive",
            "/work/repo",
        ]
        .map(String::from)
        .to_vec(),
        cfg,
    )
    .mount(volume, "/work", true)
    .mount(&cfg.vulndb_volume, "/db", true)
    .env("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", "/db/osv")
    // The offline DB is large; a soft Go heap limit keeps osv inside the
    // 512 MB container cap instead of being OOM-killed.
    .env("GOMEMLIMIT", "400MiB")
    .env("GOGC", "50");
    let out = docker_sandbox::run(cfg, spec).await?;
    finished("osv", &out)?;
    // Exit 0 = clean, 1 = vulnerabilities found, 128 = no packages found.
    match out.exit_code {
        Some(0) | Some(1) => parse_osv(&out.stdout),
        Some(128) => Ok(Vec::new()),
        _ => Err(ScannerError::Failed("osv-scanner")),
    }
}

pub async fn trivy(cfg: &SandboxConfig, volume: &str) -> Result<Vec<VulnHit>, ScannerError> {
    let spec = RunSpec::new(
        "trivy",
        &cfg.scanner_image,
        [
            "trivy",
            "fs",
            "--cache-dir",
            "/db/trivy",
            "--skip-db-update",
            "--skip-java-db-update",
            "--offline-scan",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--quiet",
            "--exit-code",
            "0",
            "/work/repo",
        ]
        .map(String::from)
        .to_vec(),
        cfg,
    )
    .mount(volume, "/work", true)
    .mount(&cfg.vulndb_volume, "/db", true)
    .env("GOMEMLIMIT", "400MiB");
    let out = docker_sandbox::run(cfg, spec).await?;
    finished("trivy", &out)?;
    if out.exit_code != Some(0) {
        return Err(ScannerError::Failed("trivy"));
    }
    parse_trivy(&out.stdout)
}

// ------------------------------------------------------------------ nuclei

#[derive(Debug, Clone, Serialize)]
pub struct NucleiHit {
    pub template_id: String,
    pub check: String,
    pub severity: Severity,
    pub name: String,
    pub matched_path: String,
    pub matcher: Option<String>,
}

pub fn parse_nuclei(raw: &[u8]) -> Vec<NucleiHit> {
    String::from_utf8_lossy(raw)
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| {
            let check = v["info"]["metadata"]["shipgate_check"]
                .as_str()?
                .to_string();
            let matched = v["matched-at"].as_str().unwrap_or_default();
            let path = url::Url::parse(matched)
                .map(|u| u.path().to_string())
                .unwrap_or_else(|_| matched.chars().take(200).collect());
            Some(NucleiHit {
                template_id: v["template-id"].as_str().unwrap_or_default().to_string(),
                check,
                severity: v["info"]["severity"]
                    .as_str()
                    .and_then(Severity::parse)
                    .unwrap_or(Severity::Medium),
                name: v["info"]["name"].as_str().unwrap_or_default().to_string(),
                matched_path: path,
                matcher: v["matcher-name"].as_str().map(String::from),
            })
        })
        .collect()
}

pub async fn nuclei(
    cfg: &SandboxConfig,
    url: &str,
    host: &str,
    ip: IpAddr,
) -> Result<Vec<NucleiHit>, ScannerError> {
    let spec = RunSpec::new(
        "nuclei",
        &cfg.scanner_image,
        [
            "nuclei",
            "-u",
            url,
            "-t",
            "/opt/shipgate/rules/nuclei",
            "-jsonl",
            "-silent",
            "-no-color",
            "-duc",
            "-no-interactsh",
            "-omit-raw",
            "-omit-template",
            "-rate-limit",
            "20",
            "-timeout",
            "5",
            "-retries",
            "0",
            "-disable-redirects",
        ]
        .map(String::from)
        .to_vec(),
        cfg,
    )
    .net(Net::Pinned {
        host: host.to_string(),
        ip,
    })
    .env("HOME", "/tmp");
    let out = docker_sandbox::run(cfg, spec).await?;
    finished("nuclei", &out)?;
    Ok(parse_nuclei(&out.stdout))
}

// ---------------------------------------------------------------- auth-sim

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct AuthSimStep {
    pub step: u8,
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct AuthSimFinding {
    pub kind: String,
    pub severity: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub proof: Value,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct SessionCookie {
    pub name: String,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct AuthSimReport {
    pub ok: bool,
    #[serde(default)]
    pub steps: Vec<AuthSimStep>,
    #[serde(default)]
    pub findings: Vec<AuthSimFinding>,
    #[serde(default)]
    pub resources_tested: u32,
    #[serde(default)]
    pub session_cookies: Vec<SessionCookie>,
}

pub async fn auth_sim(
    cfg: &SandboxConfig,
    input: &Value,
    host: &str,
    ip: IpAddr,
) -> Result<AuthSimReport, ScannerError> {
    let stdin = serde_json::to_vec(input).map_err(|_| ScannerError::Failed("auth-sim"))?;
    let spec = RunSpec::new(
        "authsim",
        &cfg.auth_sim_image,
        vec!["node".into(), "/app/dist/simulate_bola.js".into()],
        cfg,
    )
    .net(Net::Pinned {
        host: host.to_string(),
        ip,
    })
    // Chromium needs more headroom than the CLI scanners.
    .memory_mb(cfg.scan_memory_limit_mb.max(1024))
    .stdin(stdin);
    let out = docker_sandbox::run(cfg, spec).await?;
    finished("auth-sim", &out)?;
    serde_json::from_slice(&out.stdout).map_err(|_| ScannerError::Parse("auth-sim"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_container_that_never_ran_is_never_a_clean_result() {
        let out = |exit_code, timed_out| docker_sandbox::RunOutput {
            exit_code,
            stdout: Vec::new(),
            stderr: String::new(),
            timed_out,
            elapsed: std::time::Duration::ZERO,
        };
        assert!(finished("x", &out(Some(0), false)).is_ok());
        assert!(finished("x", &out(Some(1), false)).is_ok());
        for bad in [Some(125), Some(126), Some(127), Some(137), None] {
            assert!(finished("x", &out(bad, false)).is_err(), "{bad:?}");
        }
        assert!(finished("x", &out(Some(0), true)).is_err());
    }

    /// Every shipped opengrep rule must name a real check and severity, or its
    /// matches would be silently dropped (or mis-scored) by `parse_opengrep`.
    #[test]
    fn every_opengrep_rule_names_a_real_check_and_severity() {
        use crate::engine::types::{CheckKey, Severity};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/opengrep");
        let mut rules = 0;
        for entry in std::fs::read_dir(&dir).expect("rules/opengrep exists") {
            let path = entry.expect("readable entry").path();
            let text = std::fs::read_to_string(&path).expect("readable rule file");
            let ids = text.matches("\n  - id: ").count();
            let metas: Vec<&str> = text
                .lines()
                .filter(|l| l.trim_start().starts_with("metadata:"))
                .collect();
            assert_eq!(
                ids,
                metas.len(),
                "{}: every rule needs metadata",
                path.display()
            );
            for m in metas {
                let field = |name: &str| {
                    m.split(&format!("{name}: "))
                        .nth(1)
                        .and_then(|r| r.split([',', ' ', '}']).next())
                        .unwrap_or_default()
                        .to_string()
                };
                let check = field("shipgate_check");
                assert!(
                    CheckKey::parse(&check).is_some() && check != "full_audit",
                    "{}: unknown check {check:?}",
                    path.display()
                );
                assert!(
                    Severity::parse(&field("shipgate_severity")).is_some(),
                    "{}: {m}",
                    path.display()
                );
                rules += 1;
            }
        }
        assert!(rules >= 50, "expected the full rule set, found {rules}");
    }

    #[test]
    fn opengrep_results_map_to_checks() {
        let raw = br#"{"results":[{"check_id":"rules.opengrep.sg-md5-password","path":"/work/repo/routes/users.js",
          "start":{"line":4},"end":{"line":4},
          "extra":{"message":"MD5 password","lines":"md5(secret)","metadata":{"shipgate_check":"password_hashing",
          "shipgate_severity":"critical","confidence":"high","remediation":"Use Argon2id"}}},
          {"check_id":"other","path":"x","start":{"line":1},"end":{"line":1},"extra":{"metadata":{}}}],"errors":[]}"#;
        let hits = parse_opengrep(raw).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "sg-md5-password");
        assert_eq!(hits[0].check, "password_hashing");
        assert_eq!(hits[0].path, "routes/users.js");
        assert!(hits[0].high_confidence);
        assert_eq!(hits[0].severity, Severity::Critical);
    }

    #[test]
    fn gitleaks_output_never_keeps_the_secret_or_author() {
        let secret = format!("{}{}", "sk_live_", "abcdefghijklmnopqrstuvwx");
        let raw = format!(
            r#"[{{"RuleID":"stripe-access-token","Description":"Stripe","File":"/work/repo/.env","StartLine":3,
              "Secret":"{secret}","Commit":"0123456789abcdef0123","Author":"Jane","Email":"jane@x.test"}}]"#
        );
        let hits = parse_gitleaks(raw.as_bytes()).unwrap();
        let json = serde_json::to_string(&hits).unwrap();
        assert!(!json.contains("abcdefghijkl"));
        assert!(!json.contains("jane"));
        assert!(!json.contains("Jane"));
        assert_eq!(hits[0].commit.as_deref(), Some("0123456789ab"));
        assert_eq!(hits[0].path, ".env");
        assert!(parse_gitleaks(b"").unwrap().is_empty());
    }

    #[test]
    fn vulns_merge_across_scanners() {
        let osv = vec![VulnHit {
            package: "lodash".into(),
            version: "4.17.15".into(),
            ecosystem: "npm".into(),
            ids: vec!["GHSA-35jh-r3h4-6jhm".into(), "CVE-2021-23337".into()],
            severity: Severity::High,
            summary: String::new(),
            fixed_version: None,
            source: "package-lock.json".into(),
            sources: vec!["osv-scanner"],
        }];
        let trivy = vec![VulnHit {
            ids: vec!["CVE-2021-23337".into()],
            severity: Severity::Critical,
            fixed_version: Some("4.17.21".into()),
            sources: vec!["trivy"],
            ..osv[0].clone()
        }];
        let m = merge_vulns(osv, trivy);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].severity, Severity::Critical);
        assert_eq!(m[0].sources, vec!["osv-scanner", "trivy"]);
        assert_eq!(m[0].fixed_version.as_deref(), Some("4.17.21"));
    }

    #[test]
    fn nuclei_jsonl_keeps_only_tagged_templates() {
        let raw = b"{\"template-id\":\"shipgate-exposed-sensitive-files\",\"info\":{\"name\":\"Exposed\",\"severity\":\"critical\",\"metadata\":{\"shipgate_check\":\"exposed_files\"}},\"matched-at\":\"http://h:4000/.env\",\"matcher-name\":\"dotenv\"}\nnot json\n";
        let hits = parse_nuclei(raw);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].matched_path, "/.env");
        assert_eq!(hits[0].severity, Severity::Critical);
    }
}
