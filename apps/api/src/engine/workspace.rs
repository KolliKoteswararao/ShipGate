//! Per-scan workspace: a dedicated Docker volume holding a static clone of the
//! customer repository. Nothing from the repository is ever executed: the clone
//! runs with hooks disabled, no submodules and no checkout filters, and every
//! later scanner mounts the volume read-only with `--network none`.

use serde::Deserialize;
use uuid::Uuid;

use super::docker_sandbox::{self, Net, RunSpec};
use crate::config::SandboxConfig;

/// `owner/name`, validated with the same rule as the `scans.target_repo` column.
pub fn valid_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let ok = |s: Option<&str>| {
        s.is_some_and(|p| {
            !p.is_empty()
                && p.len() <= 100
                && p != "."
                && p != ".."
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        })
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

pub fn volume_name(scan_id: Uuid) -> String {
    format!("sg-scan-{}", scan_id.simple())
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Manifest {
    pub ecosystem: String,
    pub path: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub dev_dependencies: Vec<String>,
    #[serde(default)]
    pub versions: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UnusedDep {
    pub manifest: String,
    pub name: String,
}

/// A table created in a Supabase migration that no migration puts under RLS.
#[derive(Debug, Clone, Deserialize)]
pub struct SqlTable {
    pub file: String,
    pub line: i32,
    pub table: String,
}

/// Output of `inventory.mjs` (static file/manifest facts).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Inventory {
    #[serde(default)]
    pub tracked_file_count: u64,
    #[serde(default)]
    pub commit_count: u64,
    #[serde(default)]
    pub remote_branch_count: u64,
    #[serde(default)]
    pub tracked_env_files: Vec<String>,
    #[serde(default)]
    pub gitignore_present: bool,
    #[serde(default)]
    pub gitignore_covers_env: bool,
    #[serde(default)]
    pub manifests: Vec<Manifest>,
    #[serde(default)]
    pub unused_dependencies: Vec<UnusedDep>,
    #[serde(default)]
    pub demo_routes: Vec<String>,
    #[serde(default)]
    pub rate_limit_libraries: Vec<String>,
    #[serde(default)]
    pub lockfiles: Vec<String>,
    #[serde(default)]
    pub supabase_tables_without_rls: Vec<SqlTable>,
    /// Raw text of the repository's `.shipgateignore`, if any.
    #[serde(default)]
    pub policy_file: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Workspace {
    pub volume: String,
    pub commit_sha: Option<String>,
    pub inventory: Inventory,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkspaceError {
    #[error("repository could not be cloned")]
    CloneFailed,
    #[error("repository inventory failed")]
    InventoryFailed,
    #[error("sandbox error: {0}")]
    Sandbox(#[from] docker_sandbox::SandboxError),
}

impl WorkspaceError {
    pub fn code(&self) -> &'static str {
        match self {
            WorkspaceError::CloneFailed => "repo_clone_failed",
            WorkspaceError::InventoryFailed => "repo_inventory_failed",
            WorkspaceError::Sandbox(_) => "sandbox_unavailable",
        }
    }
}

/// Where a repository is cloned from. A token, when present, is an
/// installation token scoped to this one repository; it reaches git only via
/// stdin and an environment variable inside the sandbox (never argv, so it is
/// not visible in the host's process list) and is not written to .git/config.
pub struct CloneSource<'a> {
    pub base_url: &'a str,
    pub token: Option<&'a crate::config::Secret>,
}

impl<'a> CloneSource<'a> {
    pub fn public(cfg: &'a SandboxConfig) -> Self {
        Self {
            base_url: &cfg.git_base_url,
            token: None,
        }
    }
}

/// Creates the volume, clones the repository into `/work/repo` and runs the
/// static inventory.
pub async fn prepare(
    cfg: &SandboxConfig,
    scan_id: Uuid,
    repo: &str,
    source: CloneSource<'_>,
    at: Option<&Checkout>,
) -> Result<Workspace, WorkspaceError> {
    let volume = volume_name(scan_id);
    clone_into(cfg, &volume, repo, &source, at).await?;
    finish_prepare(cfg, volume).await
}

/// A specific commit to scan (CI Ship-Gate). `pr_number` also fetches
/// `refs/pull/<n>/head`, which holds commits of PRs opened from forks.
#[derive(Debug, Clone)]
pub struct Checkout {
    pub sha: String,
    pub pr_number: Option<u32>,
}

/// Clones `repo` into `/work/repo` on `volume` (created here) and, when
/// `checkout` is given, detaches HEAD at that commit. Nothing is executed
/// from the repository: hooks, submodules and LFS filters are all off.
pub async fn clone_into(
    cfg: &SandboxConfig,
    volume: &str,
    repo: &str,
    source: &CloneSource<'_>,
    checkout: Option<&Checkout>,
) -> Result<(), WorkspaceError> {
    if !valid_repo(repo) {
        return Err(WorkspaceError::CloneFailed);
    }
    if let Some(c) = checkout {
        if !valid_sha(&c.sha) {
            return Err(WorkspaceError::CloneFailed);
        }
    }
    docker_sandbox::create_volume(cfg, volume).await?;
    let url = format!("{}/{}.git", source.base_url.trim_end_matches('/'), repo);
    // Full history on every branch is required for check 18. Hooks are off via
    // GIT_CONFIG_* in the image; these flags repeat it defensively.
    let git_flags = "-c core.hooksPath=/dev/null -c core.symlinks=false \
        -c filter.lfs.smudge= -c filter.lfs.process= -c filter.lfs.required=false";
    let mut script = String::from("set -eu\n");
    if source.token.is_some() {
        // Extra config entry #4 (the image defines 0-3): an auth header built
        // from the token read on stdin. Env only; never on a command line.
        script.push_str(
            "IFS= read -r T\n\
             export GIT_CONFIG_COUNT=5 GIT_CONFIG_KEY_4=http.extraHeader\n\
             GIT_CONFIG_VALUE_4=\"Authorization: Basic $(printf 'x-access-token:%s' \"$T\" | base64 -w0)\"\n\
             export GIT_CONFIG_VALUE_4\nunset T\n",
        );
    }
    script.push_str(&format!(
        "git {git_flags} clone --quiet --no-recurse-submodules --no-tags -- \"$1\" /work/repo\n"
    ));
    if let Some(c) = checkout {
        if let Some(n) = c.pr_number {
            // A number only (no user text reaches the shell script).
            script.push_str(&format!(
                "git {git_flags} -C /work/repo fetch --quiet --no-tags origin \"+refs/pull/{n}/head:refs/remotes/origin/pr/{n}\"\n"
            ));
        }
        script.push_str(&format!(
            "git {git_flags} -C /work/repo checkout --quiet --detach \"$2\"\n"
        ));
    }
    let mut cmd = vec!["sh".to_string(), "-c".into(), script, "clone".into(), url];
    if let Some(c) = checkout {
        cmd.push(c.sha.clone());
    }
    let mut spec = RunSpec::new("clone", &cfg.scanner_image, cmd, cfg)
        .net(Net::Bridge)
        .mount(volume, "/work", false);
    if let Some(t) = source.token {
        spec = spec.stdin(format!("{}\n", t.expose()).into_bytes());
    }
    let out = docker_sandbox::run(cfg, spec).await?;
    if !out.success() {
        tracing::warn!(volume, timed_out = out.timed_out, "clone failed");
        return Err(WorkspaceError::CloneFailed);
    }
    Ok(())
}

pub fn valid_sha(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit())
}

async fn finish_prepare(cfg: &SandboxConfig, volume: String) -> Result<Workspace, WorkspaceError> {
    let sha = RunSpec::new(
        "revparse",
        &cfg.scanner_image,
        vec![
            "git".into(),
            "-C".into(),
            "/work/repo".into(),
            "rev-parse".into(),
            "HEAD".into(),
        ],
        cfg,
    )
    .mount(&volume, "/work", true);
    let commit_sha = docker_sandbox::run(cfg, sha)
        .await
        .ok()
        .filter(|o| o.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| s.len() >= 7 && s.len() <= 64 && s.chars().all(|c| c.is_ascii_hexdigit()));

    let inv = RunSpec::new(
        "inventory",
        &cfg.scanner_image,
        vec![
            "node".into(),
            "/opt/shipgate/bin/inventory.mjs".into(),
            "/work/repo".into(),
        ],
        cfg,
    )
    .mount(&volume, "/work", true);
    let out = docker_sandbox::run(cfg, inv).await?;
    if !out.success() {
        return Err(WorkspaceError::InventoryFailed);
    }
    let inventory: Inventory =
        serde_json::from_slice(&out.stdout).map_err(|_| WorkspaceError::InventoryFailed)?;
    Ok(Workspace {
        volume,
        commit_sha,
        inventory,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_names_are_strict() {
        assert!(valid_repo("vercel/next.js"));
        assert!(valid_repo("a-b/c_d"));
        for bad in [
            "", "a", "a/b/c", "../etc", "a/..", "a b/c", "a/b;rm", "-o/x",
        ] {
            if bad == "-o/x" {
                // Leading dash is allowed by GitHub naming rules; the clone
                // passes the URL after `--`, so it can never become an option.
                assert!(valid_repo(bad));
                continue;
            }
            assert!(!valid_repo(bad), "{bad}");
        }
    }
}
