//! Fail-fast, strongly typed configuration.
//!
//! Every variable is read once at startup. Any missing, malformed or weak value
//! aborts the process with a list of *names* (never values) of the offending
//! variables. Secret values are wrapped in [`Secret`] so they can never be
//! printed through `Debug`/`Display` by accident.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

use base64::Engine;
use ipnet::IpNet;
use url::Url;

/// A string that never reveals its contents through formatting.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(v: impl Into<String>) -> Self {
        Self(v.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnv {
    Development,
    Production,
}

impl AppEnv {
    pub fn is_production(self) -> bool {
        matches!(self, AppEnv::Production)
    }
}

#[derive(Debug, Clone)]
pub struct GithubOAuthConfig {
    pub client_id: String,
    pub client_secret: Secret,
}

#[derive(Debug, Clone)]
pub struct GithubAppConfig {
    pub app_id: String,
    /// The app's public URL name (github.com/apps/<slug>), for install links.
    pub slug: String,
    pub private_key_pem: Secret,
    pub webhook_secret: Secret,
}

#[derive(Debug, Clone)]
pub struct StripeConfig {
    pub secret_key: Secret,
    pub webhook_secret: Secret,
    pub price_pass_usd: String,
    pub price_solo_usd: String,
    pub price_agency_usd: String,
}

#[derive(Debug, Clone)]
pub struct RazorpayConfig {
    pub key_id: String,
    pub key_secret: Secret,
    pub webhook_secret: Secret,
    pub plan_solo_inr: String,
    pub plan_agency_inr: String,
    /// One-time Audit Pass price in paise (default ₹2,999).
    pub pass_amount_paise: u64,
}

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub scanner_image: String,
    pub auth_sim_image: String,
    pub scan_timeout_secs: u64,
    pub scan_memory_limit_mb: u64,
    /// Max scans executing at once in this API process.
    pub scan_concurrency: usize,
    /// Path or name of the docker CLI used to launch sandboxes.
    pub docker_bin: String,
    /// Named volume holding offline vulnerability databases (osv + trivy).
    pub vulndb_volume: String,
    /// Git host repositories are cloned from. Always https://github.com in
    /// production; a local git daemon may be used in development fixtures.
    pub git_base_url: String,
    /// Development only: private networks the SSRF guard may reach (for local
    /// vulnerable fixtures). Rejected at startup in production.
    pub ssrf_dev_allow: Vec<IpNet>,
    /// OCI runtime for scan sandboxes (`SANDBOX_RUNTIME`, e.g. `runsc` for
    /// gVisor). `None` uses the Docker daemon's default runtime.
    pub runtime: Option<String>,
    /// Development only: a PEM CA file the live scanner also trusts, so a
    /// local staging stack with a private certificate can be scanned over
    /// HTTPS (`SCAN_DEV_CA_FILE`). Rejected at startup in production.
    pub dev_ca_file: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub app_env: AppEnv,
    pub api_host: IpAddr,
    pub api_port: u16,
    /// Public base URL of this API (used for OAuth redirect URIs).
    pub api_public_url: Url,
    pub frontend_url: Url,
    /// Exact origins (scheme://host[:port]) permitted for CORS + CSRF checks.
    pub allowed_origins: Vec<String>,
    pub trust_proxy_headers: bool,
    /// Seconds the API stays alive after it stops accepting connections on
    /// shutdown (SHUTDOWN_LINGER_SECS, 0-60, default 15). While it lingers,
    /// connections are refused at once, so nginx retries on another replica
    /// and marks this one down before its address disappears (rolling deploy).
    pub shutdown_linger_secs: u64,

    pub database_url: Secret,
    pub database_max_connections: u32,
    pub redis_url: Secret,

    pub jwt_signing_secret: Secret,
    pub encryption_master_key: [u8; 32],
    /// Retired master keys, newest first (ENCRYPTION_MASTER_KEY_PREVIOUS):
    /// decrypt and certificate-verify only, never used for new data.
    pub encryption_master_key_previous: Vec<[u8; 32]>,
    pub admin_route_prefix: String,
    pub admin_ip_allowlist: Vec<IpNet>,

    pub github_oauth: Option<GithubOAuthConfig>,
    pub github_app: Option<GithubAppConfig>,
    pub anthropic_api_key: Option<Secret>,
    pub autofix_model: String,
    pub stripe: Option<StripeConfig>,
    pub razorpay: Option<RazorpayConfig>,
    pub sandbox: SandboxConfig,
}

/// All problems found while loading configuration. Contains variable names and
/// reasons only, never values.
#[derive(Debug, Default)]
pub struct ConfigErrors(pub Vec<String>);

impl fmt::Display for ConfigErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "invalid configuration ({} problem(s)):", self.0.len())?;
        for e in &self.0 {
            writeln!(f, "  - {e}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigErrors {}

const FORBIDDEN_ADMIN_PREFIXES: &[&str] = &[
    "/admin",
    "/administrator",
    "/dashboard",
    "/internal",
    "/debug",
    "/api",
    "/api/admin",
    "/manage",
    "/console",
    "/_sg_internal_9f4a2c",
];

const WEAK_MARKERS: &[&str] = &[
    "changeme",
    "change_me",
    "password",
    "secret",
    "example",
    "placeholder",
    "xxxx",
];

struct Reader<'a> {
    vars: &'a HashMap<String, String>,
    errors: Vec<String>,
}

impl<'a> Reader<'a> {
    fn get(&self, key: &str) -> Option<&'a str> {
        self.vars
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
    }

    fn required(&mut self, key: &str) -> Option<&'a str> {
        let v = self.get(key);
        if v.is_none() {
            self.errors.push(format!("{key}: required but missing"));
        }
        v
    }

    fn err(&mut self, key: &str, why: &str) {
        self.errors.push(format!("{key}: {why}"));
    }

    fn parse_url(&mut self, key: &str, require_https: bool) -> Option<Url> {
        let raw = self.required(key)?;
        match Url::parse(raw) {
            Ok(u) if u.scheme() == "https" || (!require_https && u.scheme() == "http") => {
                if u.host_str().is_none() {
                    self.err(key, "must include a host");
                    return None;
                }
                Some(u)
            }
            Ok(_) => {
                self.err(
                    key,
                    if require_https {
                        "must use https in production"
                    } else {
                        "must be an http(s) URL"
                    },
                );
                None
            }
            Err(_) => {
                self.err(key, "not a valid URL");
                None
            }
        }
    }

    fn parse_num<T: std::str::FromStr>(&mut self, key: &str, default: T) -> T {
        match self.get(key) {
            None => default,
            Some(v) => v.parse().unwrap_or_else(|_| {
                self.err(key, "not a valid number");
                default
            }),
        }
    }

    /// All-or-nothing group of optional variables.
    fn group(&mut self, keys: &[&str]) -> Option<Vec<&'a str>> {
        let vals: Vec<Option<&'a str>> = keys.iter().map(|k| self.get(k)).collect();
        let present = vals.iter().filter(|v| v.is_some()).count();
        if present == 0 {
            return None;
        }
        if present != keys.len() {
            for (k, v) in keys.iter().zip(&vals) {
                if v.is_none() {
                    self.err(k, "required when any related variable in its group is set");
                }
            }
            return None;
        }
        Some(vals.into_iter().map(|v| v.unwrap_or_default()).collect())
    }
}

fn looks_weak(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    if WEAK_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    let mut distinct: Vec<char> = v.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    distinct.len() < 10
}

/// Normalizes an origin string to `scheme://host[:port]` (no path/trailing slash).
pub fn normalize_origin(raw: &str) -> Option<String> {
    let u = Url::parse(raw.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return None;
    }
    if u.path() != "/" && !u.path().is_empty() || u.query().is_some() || u.fragment().is_some() {
        return None;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    Some(u.origin().ascii_serialization())
}

impl Config {
    /// Loads configuration from the process environment.
    pub fn from_env() -> Result<Self, ConfigErrors> {
        let vars: HashMap<String, String> = std::env::vars().collect();
        Self::from_map(&vars)
    }

    /// Loads configuration from an explicit map (used by tests).
    pub fn from_map(vars: &HashMap<String, String>) -> Result<Self, ConfigErrors> {
        let mut r = Reader {
            vars,
            errors: Vec::new(),
        };

        let app_env = match r.required("APP_ENV") {
            Some("production") => AppEnv::Production,
            Some("development") => AppEnv::Development,
            Some(_) => {
                r.err("APP_ENV", "must be 'development' or 'production'");
                AppEnv::Production
            }
            None => AppEnv::Production,
        };
        let prod = app_env.is_production();

        let api_host = match r.get("API_HOST").unwrap_or("0.0.0.0").parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => {
                r.err("API_HOST", "must be an IP address");
                IpAddr::from([0, 0, 0, 0])
            }
        };
        let api_port: u16 = r.parse_num("API_PORT", 8080);
        let api_public_url = r.parse_url("API_PUBLIC_URL", prod);
        let frontend_url = r.parse_url("FRONTEND_URL", prod);

        let mut allowed_origins = Vec::new();
        if let Some(raw) = r.required("ALLOWED_ORIGINS") {
            for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if part.contains('*') {
                    r.err("ALLOWED_ORIGINS", "wildcards are not permitted");
                    continue;
                }
                match normalize_origin(part) {
                    Some(o) if prod && !o.starts_with("https://") => r.err(
                        "ALLOWED_ORIGINS",
                        "every origin must use https in production",
                    ),
                    Some(o) => allowed_origins.push(o),
                    None => r.err(
                        "ALLOWED_ORIGINS",
                        "each entry must be a bare origin like https://app.example.com",
                    ),
                }
            }
            if allowed_origins.is_empty() {
                r.err("ALLOWED_ORIGINS", "must contain at least one origin");
            }
        }
        if let Some(f) = &frontend_url {
            let fo = f.origin().ascii_serialization();
            if !allowed_origins.is_empty() && !allowed_origins.contains(&fo) {
                r.err("ALLOWED_ORIGINS", "must include the FRONTEND_URL origin");
            }
        }

        let trust_proxy_headers = match r.get("TRUST_PROXY_HEADERS") {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => {
                r.err("TRUST_PROXY_HEADERS", "must be 'true' or 'false'");
                false
            }
        };

        // --- Database ---------------------------------------------------------
        let database_url = r.required("DATABASE_URL").map(str::to_string);
        if let Some(db) = &database_url {
            match Url::parse(db) {
                Ok(u) if matches!(u.scheme(), "postgres" | "postgresql") => {
                    let user = u.username();
                    if user.is_empty() || user == "postgres" {
                        r.err("DATABASE_URL", "must connect as the non-superuser application role (e.g. shipgate_app)");
                    }
                    let pw = u.password().unwrap_or("");
                    if pw.is_empty() || (prod && (pw.len() < 16 || looks_weak(pw))) {
                        r.err("DATABASE_URL", "database password is missing or weak");
                    }
                    if prod {
                        let ssl = u
                            .query_pairs()
                            .find(|(k, _)| k == "sslmode")
                            .map(|(_, v)| v.into_owned());
                        if !matches!(
                            ssl.as_deref(),
                            Some("require" | "verify-ca" | "verify-full")
                        ) {
                            r.err(
                                "DATABASE_URL",
                                "sslmode=require (or verify-full) is mandatory in production",
                            );
                        }
                    }
                }
                _ => r.err("DATABASE_URL", "must be a postgres:// URL"),
            }
        }
        let database_max_connections: u32 = r.parse_num("DATABASE_MAX_CONNECTIONS", 10);
        if !(1..=100).contains(&database_max_connections) {
            r.err("DATABASE_MAX_CONNECTIONS", "must be between 1 and 100");
        }

        let redis_url = r.required("REDIS_URL").map(str::to_string);
        if let Some(rd) = &redis_url {
            match Url::parse(rd) {
                Ok(u) if matches!(u.scheme(), "redis" | "rediss") => {
                    let pw = u.password().unwrap_or("");
                    if prod && (pw.len() < 16 || looks_weak(pw)) {
                        r.err(
                            "REDIS_URL",
                            "a strong password (16+ chars) is mandatory in production",
                        );
                    }
                }
                _ => r.err("REDIS_URL", "must be a redis:// or rediss:// URL"),
            }
        }

        // --- Crypto & auth ----------------------------------------------------
        let jwt_signing_secret = r.required("JWT_SIGNING_SECRET").map(str::to_string);
        if let Some(s) = &jwt_signing_secret {
            if s.len() < 64 || looks_weak(s) {
                r.err(
                    "JWT_SIGNING_SECRET",
                    "must be at least 64 random characters",
                );
            }
        }

        let mut encryption_master_key = [0u8; 32];
        if let Some(k) = r.required("ENCRYPTION_MASTER_KEY") {
            match base64::engine::general_purpose::STANDARD.decode(k) {
                Ok(bytes) if bytes.len() == 32 => {
                    let distinct = {
                        let mut b = bytes.clone();
                        b.sort_unstable();
                        b.dedup();
                        b.len()
                    };
                    if distinct < 16 {
                        r.err(
                            "ENCRYPTION_MASTER_KEY",
                            "key material has too little entropy",
                        );
                    }
                    encryption_master_key.copy_from_slice(&bytes);
                }
                _ => r.err(
                    "ENCRYPTION_MASTER_KEY",
                    "must be exactly 32 bytes, standard base64-encoded",
                ),
            }
        }
        let mut encryption_master_key_previous = Vec::new();
        if let Some(raw) = r.get("ENCRYPTION_MASTER_KEY_PREVIOUS") {
            for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                match base64::engine::general_purpose::STANDARD.decode(part) {
                    Ok(b) if b.len() == 32 => {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&b);
                        if k == encryption_master_key {
                            r.err(
                                "ENCRYPTION_MASTER_KEY_PREVIOUS",
                                "must not contain the current ENCRYPTION_MASTER_KEY",
                            );
                        } else if !encryption_master_key_previous.contains(&k) {
                            encryption_master_key_previous.push(k);
                        }
                    }
                    _ => r.err(
                        "ENCRYPTION_MASTER_KEY_PREVIOUS",
                        "each entry must be 32 bytes, standard base64-encoded",
                    ),
                }
            }
            if encryption_master_key_previous.len() > 3 {
                r.err(
                    "ENCRYPTION_MASTER_KEY_PREVIOUS",
                    "keep at most 3 retired keys; re-wrap and drop older ones",
                );
            }
        }
        if let (Some(j), true) = (&jwt_signing_secret, encryption_master_key != [0u8; 32]) {
            if base64::engine::general_purpose::STANDARD
                .decode(j.as_bytes())
                .ok()
                .as_deref()
                == Some(&encryption_master_key[..])
            {
                r.err("JWT_SIGNING_SECRET", "must not reuse ENCRYPTION_MASTER_KEY");
            }
        }

        let admin_route_prefix = r
            .required("ADMIN_ROUTE_PREFIX")
            .map(|s| s.trim_end_matches('/').to_string());
        if let Some(p) = &admin_route_prefix {
            let valid_chars = p
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-'));
            let lower = p.to_ascii_lowercase();
            if !p.starts_with('/') || p.len() < 12 || !valid_chars || p.contains("//") {
                r.err(
                    "ADMIN_ROUTE_PREFIX",
                    "must start with '/', be 12+ chars of [A-Za-z0-9_-/]",
                );
            } else if FORBIDDEN_ADMIN_PREFIXES
                .iter()
                .any(|f| lower == *f || lower.starts_with(&format!("{f}/")))
            {
                r.err(
                    "ADMIN_ROUTE_PREFIX",
                    "must not be a predictable or documented default path",
                );
            }
        }

        let mut admin_ip_allowlist = Vec::new();
        if let Some(raw) = r.get("ADMIN_IP_ALLOWLIST") {
            for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let parsed = part
                    .parse::<IpNet>()
                    .or_else(|_| part.parse::<IpAddr>().map(IpNet::from));
                match parsed {
                    Ok(net) if net.prefix_len() == 0 => r.err(
                        "ADMIN_IP_ALLOWLIST",
                        "a /0 network would expose the admin surface to everyone",
                    ),
                    Ok(net) => admin_ip_allowlist.push(net),
                    Err(_) => r.err("ADMIN_IP_ALLOWLIST", "entries must be IPs or CIDRs"),
                }
            }
        }

        // --- Optional integrations (all-or-nothing groups) --------------------
        let github_oauth = r
            .group(&["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"])
            .map(|v| GithubOAuthConfig {
                client_id: v[0].to_string(),
                client_secret: Secret::new(v[1]),
            });
        if prod && github_oauth.is_none() && r.get("GITHUB_CLIENT_ID").is_none() {
            r.err(
                "GITHUB_CLIENT_ID",
                "required in production (GitHub OAuth sign-in)",
            );
        }

        let github_app = match r.group(&[
            "GITHUB_APP_ID",
            "GITHUB_APP_PRIVATE_KEY_BASE64",
            "GITHUB_WEBHOOK_SECRET",
            "GITHUB_APP_SLUG",
        ]) {
            Some(v) if !v[0].chars().all(|c| c.is_ascii_digit()) => {
                r.err("GITHUB_APP_ID", "must be the numeric App ID");
                None
            }
            Some(v)
                if !v[3]
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                    || v[3].len() > 100 =>
            {
                r.err(
                    "GITHUB_APP_SLUG",
                    "must be the app's URL name (lowercase letters, digits, dashes)",
                );
                None
            }
            Some(v) => match base64::engine::general_purpose::STANDARD.decode(v[1]) {
                Ok(pem) if jsonwebtoken::EncodingKey::from_rsa_pem(&pem).is_ok() => {
                    Some(GithubAppConfig {
                        app_id: v[0].to_string(),
                        slug: v[3].to_string(),
                        private_key_pem: Secret::new(String::from_utf8_lossy(&pem).into_owned()),
                        webhook_secret: Secret::new(v[2]),
                    })
                }
                _ => {
                    r.err(
                        "GITHUB_APP_PRIVATE_KEY_BASE64",
                        "must be the base64-encoded .pem private key downloaded from the GitHub App",
                    );
                    None
                }
            },
            None => None,
        };
        if let Some(app) = &github_app {
            if app.webhook_secret.expose().len() < 32 {
                r.err("GITHUB_WEBHOOK_SECRET", "must be at least 32 characters");
            }
        }

        let anthropic_api_key = r.get("ANTHROPIC_API_KEY").map(Secret::new);
        if anthropic_api_key
            .as_ref()
            .is_some_and(|k| !k.expose().starts_with("sk-ant-"))
        {
            r.err(
                "ANTHROPIC_API_KEY",
                "must be an Anthropic API key (sk-ant-...)",
            );
        }
        let autofix_model = r
            .get("AUTOFIX_MODEL")
            .unwrap_or("claude-sonnet-5-5")
            .to_string();

        let stripe = r
            .group(&[
                "STRIPE_SECRET_KEY",
                "STRIPE_WEBHOOK_SECRET",
                "STRIPE_PRICE_PASS_USD",
                "STRIPE_PRICE_SOLO_USD",
                "STRIPE_PRICE_AGENCY_USD",
            ])
            .map(|v| StripeConfig {
                secret_key: Secret::new(v[0]),
                webhook_secret: Secret::new(v[1]),
                price_pass_usd: v[2].to_string(),
                price_solo_usd: v[3].to_string(),
                price_agency_usd: v[4].to_string(),
            });
        if let Some(s) = &stripe {
            if prod
                && !s.secret_key.expose().starts_with("sk_live_")
                && !s.secret_key.expose().starts_with("rk_live_")
            {
                r.err("STRIPE_SECRET_KEY", "production requires a live key");
            }
        }

        let razorpay = r
            .group(&[
                "RAZORPAY_KEY_ID",
                "RAZORPAY_KEY_SECRET",
                "RAZORPAY_WEBHOOK_SECRET",
                "RAZORPAY_PLAN_SOLO_INR",
                "RAZORPAY_PLAN_AGENCY_INR",
            ])
            .map(|v| RazorpayConfig {
                key_id: v[0].to_string(),
                key_secret: Secret::new(v[1]),
                webhook_secret: Secret::new(v[2]),
                plan_solo_inr: v[3].to_string(),
                plan_agency_inr: v[4].to_string(),
                pass_amount_paise: 299_900,
            });
        let pass_paise: u64 = r.parse_num("RAZORPAY_PASS_AMOUNT_PAISE", 299_900);
        if !(100..=10_000_000).contains(&pass_paise) {
            r.err(
                "RAZORPAY_PASS_AMOUNT_PAISE",
                "must be between 100 and 10000000 paise",
            );
        }
        let razorpay = razorpay.map(|mut c| {
            c.pass_amount_paise = pass_paise;
            c
        });
        if let Some(c) = &razorpay {
            if prod && !c.key_id.starts_with("rzp_live_") {
                r.err("RAZORPAY_KEY_ID", "production requires a live key");
            }
        }

        let sandbox = SandboxConfig {
            scanner_image: r
                .get("SCANNER_IMAGE")
                .unwrap_or("shipgate-scanner-runner:latest")
                .to_string(),
            auth_sim_image: r
                .get("AUTH_SIM_IMAGE")
                .unwrap_or("shipgate-auth-sim:latest")
                .to_string(),
            scan_timeout_secs: r.parse_num("SCAN_TIMEOUT_SECS", 120),
            scan_memory_limit_mb: r.parse_num("SCAN_MEMORY_LIMIT_MB", 512),
            scan_concurrency: r.parse_num("SCAN_CONCURRENCY", 2),
            docker_bin: r.get("DOCKER_BIN").unwrap_or("docker").to_string(),
            vulndb_volume: r
                .get("VULNDB_VOLUME")
                .unwrap_or("shipgate-vulndb")
                .to_string(),
            git_base_url: r
                .get("SCAN_GIT_BASE_URL")
                .unwrap_or("https://github.com")
                .trim_end_matches('/')
                .to_string(),
            ssrf_dev_allow: Vec::new(),
            runtime: r.get("SANDBOX_RUNTIME").map(str::to_string),
            dev_ca_file: r.get("SCAN_DEV_CA_FILE").map(str::to_string),
        };
        let mut sandbox = sandbox;
        if let Some(rt) = &sandbox.runtime {
            let ok = !rt.is_empty()
                && rt.len() <= 32
                && rt
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            if !ok {
                r.err(
                    "SANDBOX_RUNTIME",
                    "must be a runtime name such as runsc or runc",
                );
            }
        }
        if sandbox.dev_ca_file.is_some() && prod {
            r.err("SCAN_DEV_CA_FILE", "is forbidden in production");
        }
        if !(1..=8).contains(&sandbox.scan_concurrency) {
            r.err("SCAN_CONCURRENCY", "must be between 1 and 8");
        }
        if prod && sandbox.git_base_url != "https://github.com" {
            r.err(
                "SCAN_GIT_BASE_URL",
                "must be https://github.com in production",
            );
        }
        if !sandbox.git_base_url.starts_with("https://")
            && !sandbox.git_base_url.starts_with("git://")
            && !sandbox.git_base_url.starts_with("http://")
        {
            r.err(
                "SCAN_GIT_BASE_URL",
                "must be an http(s):// or git:// base URL",
            );
        }
        if let Some(raw) = r.get("SSRF_DEV_ALLOW_CIDRS") {
            if prod {
                r.err("SSRF_DEV_ALLOW_CIDRS", "is forbidden in production");
            } else {
                for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    match part.parse::<IpNet>() {
                        Ok(n) if n.prefix_len() >= 16 => sandbox.ssrf_dev_allow.push(n),
                        _ => r.err(
                            "SSRF_DEV_ALLOW_CIDRS",
                            "entries must be CIDRs no wider than /16",
                        ),
                    }
                }
            }
        }
        let valid_image = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-/:@".contains(c))
        };
        if !valid_image(&sandbox.scanner_image)
            || !valid_image(&sandbox.auth_sim_image)
            || !valid_image(&sandbox.vulndb_volume)
        {
            r.err(
                "SCANNER_IMAGE",
                "image and volume names may only contain [A-Za-z0-9._-/:@]",
            );
        }
        if !(10..=900).contains(&sandbox.scan_timeout_secs) {
            r.err("SCAN_TIMEOUT_SECS", "must be between 10 and 900");
        }
        if !(128..=4096).contains(&sandbox.scan_memory_limit_mb) {
            r.err("SCAN_MEMORY_LIMIT_MB", "must be between 128 and 4096");
        }

        let shutdown_linger_secs: u64 = r.parse_num("SHUTDOWN_LINGER_SECS", 15);
        if shutdown_linger_secs > 60 {
            r.err("SHUTDOWN_LINGER_SECS", "must be between 0 and 60");
        }

        if !r.errors.is_empty() {
            return Err(ConfigErrors(r.errors));
        }

        // Every Option below is Some: a None would have pushed an error above.
        let (
            Some(api_public_url),
            Some(frontend_url),
            Some(database_url),
            Some(redis_url),
            Some(jwt),
            Some(admin_route_prefix),
        ) = (
            api_public_url,
            frontend_url,
            database_url,
            redis_url,
            jwt_signing_secret,
            admin_route_prefix,
        )
        else {
            return Err(ConfigErrors(vec![
                "internal: incomplete configuration".into()
            ]));
        };

        Ok(Config {
            app_env,
            api_host,
            api_port,
            api_public_url,
            frontend_url,
            allowed_origins,
            trust_proxy_headers,
            database_url: Secret::new(database_url),
            database_max_connections,
            redis_url: Secret::new(redis_url),
            jwt_signing_secret: Secret::new(jwt),
            encryption_master_key,
            encryption_master_key_previous,
            shutdown_linger_secs,
            admin_route_prefix,
            admin_ip_allowlist,
            github_oauth,
            github_app,
            anthropic_api_key,
            autofix_model,
            stripe,
            razorpay,
            sandbox,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> HashMap<String, String> {
        [
            ("APP_ENV", "development"),
            ("API_PUBLIC_URL", "http://localhost:8080"),
            ("FRONTEND_URL", "http://localhost:3000"),
            ("ALLOWED_ORIGINS", "http://localhost:3000"),
            (
                "DATABASE_URL",
                "postgres://shipgate_app:devpw@localhost:5432/shipgate",
            ),
            ("REDIS_URL", "redis://:devpw@localhost:6379"),
            (
                "JWT_SIGNING_SECRET",
                "f3a9c1d27be84e0a9c6d1f2e3b4a5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d",
            ),
            (
                "ENCRYPTION_MASTER_KEY",
                "q1Zr0m6H3pLk8sT2vX9yB4nD7fJ0wE5gA1cU6iO3eR8=",
            ),
            ("ADMIN_ROUTE_PREFIX", "/_ops_7c1e9b2d"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn valid_development_config_loads() {
        let cfg = Config::from_map(&base()).expect("config should load");
        assert_eq!(cfg.app_env, AppEnv::Development);
        assert_eq!(
            cfg.allowed_origins,
            vec!["http://localhost:3000".to_string()]
        );
        assert!(format!("{:?}", cfg.jwt_signing_secret).contains("REDACTED"));
    }

    #[test]
    fn shutdown_linger_defaults_and_is_bounded() {
        assert_eq!(Config::from_map(&base()).unwrap().shutdown_linger_secs, 15);
        let mut m = base();
        m.insert("SHUTDOWN_LINGER_SECS".into(), "0".into());
        assert_eq!(Config::from_map(&m).unwrap().shutdown_linger_secs, 0);
        m.insert("SHUTDOWN_LINGER_SECS".into(), "61".into());
        let errs = Config::from_map(&m).unwrap_err().0.join("\n");
        assert!(errs.contains("SHUTDOWN_LINGER_SECS"));
    }

    #[test]
    fn missing_and_weak_values_fail_fast() {
        let mut m = base();
        m.remove("DATABASE_URL");
        m.insert("JWT_SIGNING_SECRET".into(), "changeme".into());
        m.insert("ADMIN_ROUTE_PREFIX".into(), "/admin".into());
        m.insert("ALLOWED_ORIGINS".into(), "*".into());
        let errs = Config::from_map(&m).unwrap_err().0.join("\n");
        assert!(errs.contains("DATABASE_URL"));
        assert!(errs.contains("JWT_SIGNING_SECRET"));
        assert!(errs.contains("ADMIN_ROUTE_PREFIX"));
        assert!(errs.contains("ALLOWED_ORIGINS"));
        assert!(!errs.contains("changeme"), "values must never be echoed");
    }

    #[test]
    fn sandbox_dev_overrides_are_validated_and_refused_in_production() {
        let mut m = base();
        m.insert("SSRF_DEV_ALLOW_CIDRS".into(), "172.17.0.1/32".into());
        m.insert("SCAN_GIT_BASE_URL".into(), "git://172.17.0.1:9418".into());
        let cfg = Config::from_map(&m).expect("dev overrides load in development");
        assert_eq!(cfg.sandbox.ssrf_dev_allow.len(), 1);
        assert_eq!(cfg.sandbox.git_base_url, "git://172.17.0.1:9418");
        let mut k = m.clone();
        let cur = k["ENCRYPTION_MASTER_KEY"].clone();
        k.insert(
            "ENCRYPTION_MASTER_KEY_PREVIOUS".into(),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".into(),
        );
        let cfg = Config::from_map(&k).expect("a retired key is accepted");
        assert_eq!(cfg.encryption_master_key_previous.len(), 1);
        k.insert("ENCRYPTION_MASTER_KEY_PREVIOUS".into(), cur);
        let errs = Config::from_map(&k).unwrap_err().0.join("\n");
        assert!(errs.contains("must not contain the current ENCRYPTION_MASTER_KEY"));
        let mut g = m.clone();
        g.insert("SANDBOX_RUNTIME".into(), "runsc".into());
        let cfg = Config::from_map(&g).expect("gVisor runtime is accepted");
        assert_eq!(cfg.sandbox.runtime.as_deref(), Some("runsc"));

        m.insert("SSRF_DEV_ALLOW_CIDRS".into(), "10.0.0.0/8".into());
        m.insert("SCAN_CONCURRENCY".into(), "64".into());
        m.insert("SCANNER_IMAGE".into(), "img;rm -rf /".into());
        m.insert("SANDBOX_RUNTIME".into(), "runsc --privileged".into());
        let errs = Config::from_map(&m).unwrap_err().0.join("\n");
        assert!(errs.contains("SANDBOX_RUNTIME"));
        assert!(errs.contains("SSRF_DEV_ALLOW_CIDRS"));
        assert!(errs.contains("SCAN_CONCURRENCY"));
        assert!(errs.contains("SCANNER_IMAGE") || errs.contains("image"));

        let mut p = base();
        p.insert("APP_ENV".into(), "production".into());
        p.insert("SSRF_DEV_ALLOW_CIDRS".into(), "172.17.0.1/32".into());
        p.insert("SCAN_GIT_BASE_URL".into(), "git://172.17.0.1:9418".into());
        p.insert("SCAN_DEV_CA_FILE".into(), "/certs/edge-ca.crt".into());
        let errs = Config::from_map(&p).unwrap_err().0.join("\n");
        assert!(errs.contains("SCAN_DEV_CA_FILE: is forbidden in production"));
        assert!(errs.contains("SSRF_DEV_ALLOW_CIDRS: is forbidden in production"));
        assert!(errs.contains("SCAN_GIT_BASE_URL: must be https://github.com in production"));
    }

    #[test]
    fn production_requires_tls_and_non_superuser() {
        let mut m = base();
        m.insert("APP_ENV".into(), "production".into());
        m.insert(
            "DATABASE_URL".into(),
            // A superuser URL on purpose: this test proves production rejects it.
            "postgres://postgres:short@db/shipgate".into(), // nosemgrep: sg-db-url-insecure
        );
        let errs = Config::from_map(&m).unwrap_err().0.join("\n");
        assert!(errs.contains("non-superuser"));
        assert!(errs.contains("sslmode=require"));
        assert!(errs.contains("FRONTEND_URL: must use https"));
        assert!(errs.contains("GITHUB_CLIENT_ID"));
    }
}
