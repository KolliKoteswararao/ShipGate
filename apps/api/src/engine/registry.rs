//! Slopsquatting guard: verifies every declared dependency against its live
//! public registry. AI assistants regularly invent plausible package names;
//! attackers register them. A dependency that does not exist (404) is a
//! high-severity failure; one first published in the last 14 days is a warning.
//!
//! Only fixed first-party registry hosts are contacted (never a user URL).
//! Results are cached in Redis for 24 h to stay polite to the registries.

use std::sync::Arc;
use std::time::Duration;

use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const CACHE_TTL_SECS: u64 = 24 * 3600;
const NEW_PACKAGE_DAYS: i64 = 14;
const MAX_PACKAGES: usize = 200;
const MAX_DOC_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    Npm,
    Pypi,
    Crates,
}

impl Ecosystem {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "npm" => Some(Ecosystem::Npm),
            "pypi" => Some(Ecosystem::Pypi),
            "crates" => Some(Ecosystem::Crates),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::Pypi => "PyPI",
            Ecosystem::Crates => "crates.io",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Verdict {
    Exists {
        age_days: Option<i64>,
    },
    Missing,
    /// Registry unreachable or unexpected answer: never reported as a finding.
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageCheck {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub manifest: String,
    pub verdict: Verdict,
}

/// Package names we are willing to put in a registry URL path.
pub fn valid_name(eco: Ecosystem, name: &str) -> bool {
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    let ok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    match eco {
        Ecosystem::Npm => {
            let body = match name.strip_prefix('@') {
                Some(scoped) => {
                    let mut it = scoped.splitn(2, '/');
                    let (Some(scope), Some(pkg)) = (it.next(), it.next()) else {
                        return false;
                    };
                    return !scope.is_empty()
                        && !pkg.is_empty()
                        && scope.chars().all(ok)
                        && pkg.chars().all(ok)
                        && !pkg.starts_with('.');
                }
                None => name,
            };
            body.chars().all(ok) && !body.starts_with('.')
        }
        Ecosystem::Pypi | Ecosystem::Crates => name.chars().all(ok),
    }
}

fn registry_url(eco: Ecosystem, name: &str) -> String {
    match eco {
        Ecosystem::Npm => format!("https://registry.npmjs.org/{}", name.replace('/', "%2f")),
        Ecosystem::Pypi => format!("https://pypi.org/pypi/{name}/json"),
        Ecosystem::Crates => format!("https://crates.io/api/v1/crates/{name}"),
    }
}

fn age_days(rfc3339: &str) -> Option<i64> {
    let t = time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339)
        .ok()?;
    Some((time::OffsetDateTime::now_utc() - t).whole_days())
}

/// Extracts the first-publish time from a registry document.
pub fn created_from_doc(eco: Ecosystem, doc: &Value) -> Option<i64> {
    match eco {
        Ecosystem::Npm => doc["time"]["created"].as_str().and_then(age_days),
        Ecosystem::Crates => doc["crate"]["created_at"].as_str().and_then(age_days),
        Ecosystem::Pypi => doc["releases"]
            .as_object()?
            .values()
            .flat_map(|files| files.as_array().cloned().unwrap_or_default())
            .filter_map(|f| f["upload_time_iso_8601"].as_str().and_then(age_days))
            .max(),
    }
}

async fn fetch_capped(resp: reqwest::Response) -> Option<Value> {
    if resp
        .content_length()
        .is_some_and(|l| l as usize > MAX_DOC_BYTES)
    {
        return None;
    }
    let mut resp = resp;
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_DOC_BYTES {
            return None;
        }
    }
    serde_json::from_slice(&buf).ok()
}

async fn lookup(http: &reqwest::Client, eco: Ecosystem, name: &str) -> Verdict {
    let url = registry_url(eco, name);
    let mut req = http.get(&url).timeout(Duration::from_secs(10));
    if eco == Ecosystem::Npm {
        // The abbreviated document is small; it answers "does it exist".
        req = req.header("accept", "application/vnd.npm.install-v1+json");
    }
    let Ok(resp) = req.send().await else {
        return Verdict::Unknown;
    };
    match resp.status().as_u16() {
        404 => return Verdict::Missing,
        200 => {}
        _ => return Verdict::Unknown,
    }
    let Some(doc) = fetch_capped(resp).await else {
        return Verdict::Exists { age_days: None };
    };
    if eco != Ecosystem::Npm {
        return Verdict::Exists {
            age_days: created_from_doc(eco, &doc),
        };
    }
    // npm: only young-looking packages (few versions, recently modified) need
    // the full document to read the creation time.
    let versions = doc["versions"].as_object().map(|m| m.len()).unwrap_or(0);
    let recent = doc["modified"]
        .as_str()
        .and_then(age_days)
        .is_some_and(|d| d <= NEW_PACKAGE_DAYS * 2);
    if versions > 5 || !recent {
        return Verdict::Exists { age_days: None };
    }
    let full = match http.get(&url).timeout(Duration::from_secs(10)).send().await {
        Ok(r) if r.status().is_success() => fetch_capped(r).await,
        _ => None,
    };
    Verdict::Exists {
        age_days: full.as_ref().and_then(|d| created_from_doc(eco, d)),
    }
}

fn cache_key(eco: Ecosystem, name: &str) -> String {
    format!("sg:reg:{}:{}", eco.label(), name)
}

async fn cached(redis: &mut ConnectionManager, eco: Ecosystem, name: &str) -> Option<Verdict> {
    let v: Option<String> = redis.get(cache_key(eco, name)).await.ok()?;
    serde_json::from_str(&v?)
        .ok()
        .and_then(|j: Value| match j["state"].as_str()? {
            "missing" => Some(Verdict::Missing),
            "exists" => Some(Verdict::Exists {
                age_days: j["age_days"].as_i64(),
            }),
            _ => None,
        })
}

async fn store(redis: &mut ConnectionManager, eco: Ecosystem, name: &str, v: &Verdict) {
    if matches!(v, Verdict::Unknown) {
        return;
    }
    if let Ok(s) = serde_json::to_string(v) {
        let _: redis::RedisResult<()> = redis.set_ex(cache_key(eco, name), s, CACHE_TTL_SECS).await;
    }
}

/// Verifies `(ecosystem, name, manifest)` triples, 8 at a time.
pub async fn verify(
    http: reqwest::Client,
    redis: ConnectionManager,
    packages: Vec<(Ecosystem, String, String)>,
) -> Vec<PackageCheck> {
    let permits = Arc::new(Semaphore::new(8));
    let mut set = JoinSet::new();
    let mut seen = std::collections::BTreeSet::new();
    for (eco, name, manifest) in packages.into_iter().take(MAX_PACKAGES) {
        if !valid_name(eco, &name) || !seen.insert((eco.label(), name.clone())) {
            continue;
        }
        let (http, mut redis, permits) = (http.clone(), redis.clone(), permits.clone());
        set.spawn(async move {
            let _p = permits.acquire_owned().await;
            let verdict = match cached(&mut redis, eco, &name).await {
                Some(v) => v,
                None => {
                    let v = lookup(&http, eco, &name).await;
                    store(&mut redis, eco, &name, &v).await;
                    v
                }
            };
            PackageCheck {
                ecosystem: eco,
                name,
                manifest,
                verdict,
            }
        });
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(c) = r {
            out.push(c);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn is_new(age_days: Option<i64>) -> bool {
    age_days.is_some_and(|d| d < NEW_PACKAGE_DAYS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_names_are_url_safe() {
        assert!(valid_name(Ecosystem::Npm, "@supabase/supabase-js"));
        assert!(valid_name(Ecosystem::Npm, "left-pad"));
        assert!(!valid_name(Ecosystem::Npm, "../../etc"));
        assert!(!valid_name(Ecosystem::Npm, "a/b"));
        assert!(!valid_name(Ecosystem::Npm, "@scope/"));
        assert!(!valid_name(Ecosystem::Pypi, "req uests"));
        assert_eq!(
            registry_url(Ecosystem::Npm, "@supabase/supabase-js"),
            "https://registry.npmjs.org/@supabase%2fsupabase-js"
        );
    }

    #[test]
    fn creation_time_is_read_per_registry() {
        let npm = serde_json::json!({"time":{"created":"2015-01-01T00:00:00.000Z"}});
        assert!(created_from_doc(Ecosystem::Npm, &npm).unwrap() > 3000);
        let crates = serde_json::json!({"crate":{"created_at":"2019-05-01T10:00:00.000000+00:00"}});
        assert!(created_from_doc(Ecosystem::Crates, &crates).is_some());
        assert!(is_new(Some(3)));
        assert!(!is_new(Some(30)));
        assert!(!is_new(None));
    }
}
