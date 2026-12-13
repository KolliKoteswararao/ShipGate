//! Core scan vocabulary: the 19 checks, severities and finding drafts.

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CheckKey {
    ApiKeys,
    EnvVars,
    AdminRoutes,
    Authentication,
    AccessControl,
    FormSanitization,
    XssProtection,
    RateLimiting,
    ApiEndpoints,
    CorsSettings,
    SecurityHeaders,
    DebugMode,
    Dependencies,
    UnusedBloat,
    ExposedFiles,
    DatabaseSecurity,
    PasswordHashing,
    GitSecrets,
    FullAudit,
}

impl CheckKey {
    pub const ALL: [CheckKey; 19] = [
        CheckKey::ApiKeys,
        CheckKey::EnvVars,
        CheckKey::AdminRoutes,
        CheckKey::Authentication,
        CheckKey::AccessControl,
        CheckKey::FormSanitization,
        CheckKey::XssProtection,
        CheckKey::RateLimiting,
        CheckKey::ApiEndpoints,
        CheckKey::CorsSettings,
        CheckKey::SecurityHeaders,
        CheckKey::DebugMode,
        CheckKey::Dependencies,
        CheckKey::UnusedBloat,
        CheckKey::ExposedFiles,
        CheckKey::DatabaseSecurity,
        CheckKey::PasswordHashing,
        CheckKey::GitSecrets,
        CheckKey::FullAudit,
    ];

    pub fn number(self) -> i16 {
        CheckKey::ALL
            .iter()
            .position(|k| *k == self)
            .map(|i| i as i16 + 1)
            .unwrap_or(19)
    }

    pub fn key(self) -> &'static str {
        match self {
            CheckKey::ApiKeys => "api_keys",
            CheckKey::EnvVars => "env_vars",
            CheckKey::AdminRoutes => "admin_routes",
            CheckKey::Authentication => "authentication",
            CheckKey::AccessControl => "access_control",
            CheckKey::FormSanitization => "form_sanitization",
            CheckKey::XssProtection => "xss_protection",
            CheckKey::RateLimiting => "rate_limiting",
            CheckKey::ApiEndpoints => "api_endpoints",
            CheckKey::CorsSettings => "cors_settings",
            CheckKey::SecurityHeaders => "security_headers",
            CheckKey::DebugMode => "debug_mode",
            CheckKey::Dependencies => "dependencies",
            CheckKey::UnusedBloat => "unused_bloat",
            CheckKey::ExposedFiles => "exposed_files",
            CheckKey::DatabaseSecurity => "database_security",
            CheckKey::PasswordHashing => "password_hashing",
            CheckKey::GitSecrets => "git_secrets",
            CheckKey::FullAudit => "full_audit",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        CheckKey::ALL.into_iter().find(|k| k.key() == s)
    }

    pub fn from_number(n: i16) -> Option<Self> {
        usize::try_from(n - 1)
            .ok()
            .and_then(|i| CheckKey::ALL.get(i).copied())
    }

    pub fn title(self) -> &'static str {
        match self {
            CheckKey::ApiKeys => "Hidden API Keys",
            CheckKey::EnvVars => "ENV Variable Hygiene",
            CheckKey::AdminRoutes => "Hidden Admin Routes",
            CheckKey::Authentication => "Proper Authentication",
            CheckKey::AccessControl => "Access Control (BOLA / IDOR / RLS)",
            CheckKey::FormSanitization => "Form Input Sanitization",
            CheckKey::XssProtection => "XSS Protection",
            CheckKey::RateLimiting => "Rate Limiting",
            CheckKey::ApiEndpoints => "API Endpoint Security",
            CheckKey::CorsSettings => "CORS Settings",
            CheckKey::SecurityHeaders => "Security Headers",
            CheckKey::DebugMode => "Debug Mode Disabled",
            CheckKey::Dependencies => "Updated Dependencies & Slopsquatting Guard",
            CheckKey::UnusedBloat => "Unused Code & Bloat Removal",
            CheckKey::ExposedFiles => "Exposed Sensitive Files",
            CheckKey::DatabaseSecurity => "Database Access Security",
            CheckKey::PasswordHashing => "Password Hashing",
            CheckKey::GitSecrets => "Git Commit History Secrets",
            CheckKey::FullAudit => "Full Pre-Flight Audit Report",
        }
    }

    /// Message streamed when the check starts.
    pub fn start_message(self) -> &'static str {
        match self {
            CheckKey::ApiKeys => "Scanning source and client bundles for exposed secret keys...",
            CheckKey::EnvVars => "Auditing tracked env files and secret handling...",
            CheckKey::AdminRoutes => "Probing admin and debug surfaces for missing auth...",
            CheckKey::Authentication => "Inspecting cookies, JWTs and auth flows...",
            CheckKey::AccessControl => "Launching isolated 2-user BOLA/RLS simulator...",
            CheckKey::FormSanitization => "Checking request handlers for schema validation...",
            CheckKey::XssProtection => "Hunting unsafe HTML sinks and CSP gaps...",
            CheckKey::RateLimiting => "Running a controlled 15-request burst probe...",
            CheckKey::ApiEndpoints => "Checking endpoints for mass assignment and introspection...",
            CheckKey::CorsSettings => "Sending a hostile-origin CORS preflight...",
            CheckKey::SecurityHeaders => "Auditing HTTP security headers...",
            CheckKey::DebugMode => "Probing for stack traces, source maps and debug UIs...",
            CheckKey::Dependencies => {
                "Matching dependencies against OSV/Trivy and live registries..."
            }
            CheckKey::UnusedBloat => "Mapping declared packages against imports...",
            CheckKey::ExposedFiles => "Probing for exposed .env, .git and dumps...",
            CheckKey::DatabaseSecurity => "Scanning for injectable SQL and insecure DB URLs...",
            CheckKey::PasswordHashing => "Checking password hashing algorithms...",
            CheckKey::GitSecrets => "Scanning every commit on every branch for secrets...",
            CheckKey::FullAudit => "Computing Ship-Readiness Score and launch verdict...",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" | "error" => Some(Severity::High),
            "medium" | "moderate" | "warning" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" | "unknown" | "negligible" => Some(Severity::Info),
            _ => None,
        }
    }
    /// CVSS base score to severity (CVSS v3 bands).
    pub fn from_cvss(score: f64) -> Self {
        match score {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Medium,
            s if s > 0.0 => Severity::Low,
            _ => Severity::Info,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Fail,
    Warn,
    Skipped,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::Warn => "warn",
            Status::Skipped => "skipped",
        }
    }
}

/// A normalized finding ready to persist into `scan_findings`.
#[derive(Debug, Clone, Serialize)]
pub struct FindingDraft {
    pub check: CheckKey,
    pub status: Status,
    pub severity: Severity,
    pub title: String,
    pub impact: String,
    pub remediation: String,
    pub file_path: Option<String>,
    pub line_start: Option<i32>,
    pub line_end: Option<i32>,
    pub proof: Value,
}

impl FindingDraft {
    pub fn new(
        check: CheckKey,
        status: Status,
        severity: Severity,
        title: impl Into<String>,
    ) -> Self {
        Self {
            check,
            status,
            severity,
            title: title.into(),
            impact: String::new(),
            remediation: String::new(),
            file_path: None,
            line_start: None,
            line_end: None,
            proof: Value::Object(Default::default()),
        }
    }
    pub fn fail(check: CheckKey, severity: Severity, title: impl Into<String>) -> Self {
        Self::new(check, Status::Fail, severity, title)
    }
    pub fn warn(check: CheckKey, severity: Severity, title: impl Into<String>) -> Self {
        Self::new(check, Status::Warn, severity, title)
    }
    pub fn impact(mut self, s: impl Into<String>) -> Self {
        self.impact = s.into();
        self
    }
    pub fn fix(mut self, s: impl Into<String>) -> Self {
        self.remediation = s.into();
        self
    }
    pub fn at(mut self, file: impl Into<String>, line: Option<i32>, end: Option<i32>) -> Self {
        self.file_path = Some(file.into());
        self.line_start = line.filter(|l| *l > 0);
        self.line_end = end.filter(|e| self.line_start.is_some_and(|s| *e >= s));
        self
    }
    pub fn proof(mut self, v: Value) -> Self {
        self.proof = v;
        self
    }
}

/// What one check produced.
#[derive(Debug, Default)]
pub struct CheckResult {
    pub findings: Vec<FindingDraft>,
    /// Set when the check could not run for this target (no repo, no URL...).
    pub skipped: Option<String>,
    /// Telemetry lines streamed to the live terminal.
    pub telemetry: Vec<String>,
}

impl CheckResult {
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            skipped: Some(reason.into()),
            ..Default::default()
        }
    }
    pub fn log(&mut self, line: impl Into<String>) {
        self.telemetry.push(line.into());
    }
}

/// Redacts a secret for storage: keeps only its public type prefix
/// (`sk_live_`, `ghp_`, `AKIA`, `eyJ`...), never any of its random part.
pub fn redact_secret(s: &str) -> String {
    let head: String = s.chars().take(12).collect();
    let keep = if let Some(i) = head.rfind(['_', '-']) {
        head[..=i].to_string()
    } else if head.starts_with("eyJ") {
        "eyJ".to_string()
    } else if head.starts_with("AKIA") || head.starts_with("ASIA") {
        head[..4].to_string()
    } else {
        String::new()
    };
    let total = s.chars().count();
    format!(
        "{keep}…[{} chars redacted]",
        total.saturating_sub(keep.chars().count())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nineteen_checks_numbered_in_order() {
        assert_eq!(CheckKey::ALL.len(), 19);
        assert_eq!(CheckKey::ApiKeys.number(), 1);
        assert_eq!(CheckKey::AccessControl.number(), 5);
        assert_eq!(CheckKey::FullAudit.number(), 19);
        for k in CheckKey::ALL {
            assert_eq!(CheckKey::parse(k.key()), Some(k));
        }
    }

    #[test]
    fn redaction_never_keeps_the_secret() {
        // Assembled at runtime so no key-shaped literal sits in the source.
        let s = &format!("{}{}", "sk_live_", "51HxAbCdEfGhIjKlMnOpQrSt");
        let r = redact_secret(s);
        assert!(r.starts_with("sk_live_…"));
        assert!(!r.contains("51Hx"));
        let pat = format!("{}{}", "ghp_", "Qjjx0123456789abcdefghijklmnopqrstuv");
        assert!(redact_secret(&pat).starts_with("ghp_…"));
        assert!(redact_secret("AKIAIOSFODNN7EXAMPLE").starts_with("AKIA…"));
        assert!(redact_secret("hunter2hunter2").starts_with('…'));
    }
}
