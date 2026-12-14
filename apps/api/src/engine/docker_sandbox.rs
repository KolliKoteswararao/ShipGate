//! Ephemeral, resource-capped Docker sandboxes for every scanner process.
//!
//! Every container is started with:
//! * `--rm`, a unique name, and a hard wall-clock timeout (then `docker kill`);
//! * `--memory`/`--memory-swap` (no swap), `--cpus 1`, `--pids-limit`;
//! * `--read-only` root filesystem with a size-capped `/tmp` tmpfs;
//! * `--cap-drop ALL` and `no-new-privileges`, as a non-root user;
//! * `--network none` unless the step needs the network (clone, vuln-DB
//!   refresh, live probes). Live-probe containers get the vetted target pinned
//!   in `/etc/hosts` and an unusable DNS server so no other name resolves.
//!
//! Inputs go over stdin (credentials never appear in argv or env), outputs come
//! back over stdout, capped in size.

use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use uuid::Uuid;

use crate::config::SandboxConfig;

/// Max bytes of stdout/stderr kept from one container.
const MAX_STDOUT: usize = 64 * 1024 * 1024;
const MAX_STDERR: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Net {
    /// No network at all (every static scan).
    None,
    /// Default bridge, for the clone and the vuln-DB refresh only.
    Bridge,
    /// Bridge, but only the vetted target host resolves (live probes).
    Pinned { host: String, ip: IpAddr },
}

#[derive(Debug, Clone)]
pub struct Mount {
    pub volume: String,
    pub target: &'static str,
    pub read_only: bool,
}

#[derive(Debug, Clone)]
pub struct RunSpec {
    /// Short step label used in the container name and logs.
    pub step: &'static str,
    pub image: String,
    pub cmd: Vec<String>,
    pub net: Net,
    pub mounts: Vec<Mount>,
    pub env: Vec<(&'static str, String)>,
    pub workdir: &'static str,
    /// `uid:gid`; `None` keeps the image's own non-root USER.
    pub user: Option<&'static str>,
    pub stdin: Option<Vec<u8>>,
    pub memory_mb: u64,
    /// OCI runtime (`--runtime`), e.g. `runsc` for gVisor.
    pub runtime: Option<String>,
    pub timeout: Duration,
    pub tmpfs_mb: u64,
}

impl RunSpec {
    pub fn new(step: &'static str, image: &str, cmd: Vec<String>, cfg: &SandboxConfig) -> Self {
        Self {
            step,
            image: image.to_string(),
            cmd,
            net: Net::None,
            mounts: Vec::new(),
            env: Vec::new(),
            workdir: "/tmp",
            user: None,
            stdin: None,
            memory_mb: cfg.scan_memory_limit_mb,
            runtime: cfg.runtime.clone(),
            timeout: Duration::from_secs(cfg.scan_timeout_secs),
            tmpfs_mb: 512,
        }
    }
    pub fn net(mut self, net: Net) -> Self {
        self.net = net;
        self
    }
    pub fn mount(mut self, volume: &str, target: &'static str, read_only: bool) -> Self {
        self.mounts.push(Mount {
            volume: volume.to_string(),
            target,
            read_only,
        });
        self
    }
    pub fn env(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.env.push((key, value.into()));
        self
    }
    pub fn stdin(mut self, data: Vec<u8>) -> Self {
        self.stdin = Some(data);
        self
    }
    pub fn memory_mb(mut self, mb: u64) -> Self {
        self.memory_mb = mb;
        self
    }
    pub fn user(mut self, user: &'static str) -> Self {
        self.user = Some(user);
        self
    }
}

#[derive(Debug)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub timed_out: bool,
    pub elapsed: Duration,
}

impl RunOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.exit_code == Some(0)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("failed to launch docker: {0}")]
    Spawn(#[from] std::io::Error),
    #[error("invalid sandbox argument")]
    InvalidArgument,
    #[error("docker refused the request")]
    Unavailable,
}

/// Docker object names we create: `sg-<step>-<uuid>`.
fn container_name(step: &str) -> String {
    format!("sg-{step}-{}", Uuid::new_v4().simple())
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// Builds the full `docker run` argv (pure; unit-tested).
pub fn build_args(spec: &RunSpec, name: &str) -> Result<Vec<String>, SandboxError> {
    let mut a: Vec<String> = vec![
        "run".into(),
        "--rm".into(),
        "--name".into(),
        name.into(),
        "--label".into(),
        "shipgate.sandbox=1".into(),
        "--memory".into(),
        format!("{}m", spec.memory_mb),
        "--memory-swap".into(),
        format!("{}m", spec.memory_mb),
        "--cpus".into(),
        "1".into(),
        "--pids-limit".into(),
        "512".into(),
        "--read-only".into(),
        "--tmpfs".into(),
        format!("/tmp:rw,nosuid,nodev,size={}m", spec.tmpfs_mb),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--workdir".into(),
        spec.workdir.into(),
    ];
    if let Some(rt) = &spec.runtime {
        if rt.is_empty()
            || !rt
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(SandboxError::InvalidArgument);
        }
        a.push("--runtime".into());
        a.push(rt.clone());
    }
    if spec.stdin.is_some() {
        a.push("--interactive".into());
    }
    if let Some(u) = spec.user {
        a.push("--user".into());
        a.push(u.into());
    }
    match &spec.net {
        Net::None => {
            a.push("--network".into());
            a.push("none".into());
        }
        Net::Bridge => {
            a.push("--network".into());
            a.push("bridge".into());
        }
        Net::Pinned { host, ip } => {
            a.push("--network".into());
            a.push("bridge".into());
            // An unroutable resolver: only the /etc/hosts entry below resolves.
            a.push("--dns".into());
            a.push("127.0.0.1".into());
            if host.parse::<IpAddr>().is_err() {
                if !valid_host(host) {
                    return Err(SandboxError::InvalidArgument);
                }
                a.push("--add-host".into());
                a.push(format!("{host}:{ip}"));
            }
        }
    }
    for m in &spec.mounts {
        if !m
            .volume
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(SandboxError::InvalidArgument);
        }
        a.push("--mount".into());
        a.push(format!(
            "type=volume,source={},target={}{}",
            m.volume,
            m.target,
            if m.read_only { ",readonly" } else { "" }
        ));
    }
    for (k, v) in &spec.env {
        if v.contains('\n') || v.contains('\0') {
            return Err(SandboxError::InvalidArgument);
        }
        a.push("--env".into());
        a.push(format!("{k}={v}"));
    }
    a.push("--entrypoint".into());
    a.push(
        spec.cmd
            .first()
            .cloned()
            .ok_or(SandboxError::InvalidArgument)?,
    );
    a.push(spec.image.clone());
    a.extend(spec.cmd.iter().skip(1).cloned());
    Ok(a)
}

async fn read_capped<R: AsyncReadExt + Unpin>(mut r: R, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = n.min(cap - out.len());
                    out.extend_from_slice(&buf[..take]);
                }
                // Keep draining so the child never blocks on a full pipe.
            }
        }
    }
    out
}

/// Runs one sandboxed container to completion (or timeout) and removes it.
pub async fn run(cfg: &SandboxConfig, spec: RunSpec) -> Result<RunOutput, SandboxError> {
    let name = container_name(spec.step);
    let args = build_args(&spec, &name)?;
    let started = std::time::Instant::now();
    let mut child = Command::new(&cfg.docker_bin)
        .args(&args)
        .stdin(if spec.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    if let (Some(data), Some(mut sin)) = (spec.stdin.clone(), child.stdin.take()) {
        tokio::spawn(async move {
            let _ = sin.write_all(&data).await;
            let _ = sin.shutdown().await;
        });
    }
    let out_task = tokio::spawn(read_capped(
        child.stdout.take().ok_or(SandboxError::InvalidArgument)?,
        MAX_STDOUT,
    ));
    let err_task = tokio::spawn(read_capped(
        child.stderr.take().ok_or(SandboxError::InvalidArgument)?,
        MAX_STDERR,
    ));

    let (exit_code, timed_out) = match tokio::time::timeout(spec.timeout, child.wait()).await {
        Ok(Ok(status)) => (status.code(), false),
        Ok(Err(e)) => return Err(SandboxError::Spawn(e)),
        Err(_) => {
            tracing::warn!(step = spec.step, container = %name, "sandbox timed out; killing");
            kill(cfg, &name).await;
            let _ = child.kill().await;
            (None, true)
        }
    };
    let stdout = out_task.await.unwrap_or_default();
    let stderr_raw = err_task.await.unwrap_or_default();
    let stderr = String::from_utf8_lossy(&stderr_raw).into_owned();
    let elapsed = started.elapsed();
    tracing::info!(step = spec.step, exit = ?exit_code, timed_out, ms = elapsed.as_millis() as u64, "sandbox finished");
    if exit_code.is_some_and(|c| c >= 125) {
        // 125-127 come from Docker itself (daemon refused, image missing,
        // entrypoint not runnable); its own message says why. Inputs travel
        // over stdin, so this never contains credentials.
        tracing::warn!(step = spec.step, exit = ?exit_code, docker_error = %docker_message(&stderr), "sandbox could not start");
    }
    Ok(RunOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
        elapsed,
    })
}

/// Force-removes a container (best effort; `--rm` normally does this).
pub async fn kill(cfg: &SandboxConfig, name: &str) {
    let _ = Command::new(&cfg.docker_bin)
        .args(["rm", "--force", name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

/// First line of Docker's own error output, trimmed and length-capped for logs.
fn docker_message(stderr: &str) -> String {
    let line = stderr
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("(no output)");
    line.chars().take(300).collect()
}

/// Runs a short docker CLI management command; on failure returns Docker's message.
async fn docker_cmd(cfg: &SandboxConfig, args: &[&str]) -> Result<(), String> {
    match Command::new(&cfg.docker_bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await
    {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(docker_message(&String::from_utf8_lossy(&o.stderr))),
        Err(e) => Err(format!("could not start the docker CLI: {e}")),
    }
}

/// Creates a per-scan workspace volume.
pub async fn create_volume(cfg: &SandboxConfig, name: &str) -> Result<(), SandboxError> {
    docker_cmd(
        cfg,
        &["volume", "create", "--label", "shipgate.workspace=1", name],
    )
    .await
    .map_err(|msg| {
        tracing::warn!(volume = name, docker_error = %msg, "failed to create scan workspace volume");
        SandboxError::Unavailable
    })
}

/// Destroys a per-scan workspace volume (and the cloned code with it).
pub async fn remove_volume(cfg: &SandboxConfig, name: &str) {
    if let Err(msg) = docker_cmd(cfg, &["volume", "rm", "--force", name]).await {
        tracing::warn!(volume = name, docker_error = %msg, "failed to remove scan workspace volume");
    }
}

/// Startup self-check: can this process reach the Docker daemon at all?
pub async fn self_check(cfg: &SandboxConfig) -> Result<(), String> {
    docker_cmd(cfg, &["version", "--format", "{{.Server.APIVersion}}"]).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> SandboxConfig {
        SandboxConfig {
            scanner_image: "shipgate-scanner-runner:latest".into(),
            auth_sim_image: "shipgate-auth-sim:latest".into(),
            scan_timeout_secs: 120,
            scan_memory_limit_mb: 512,
            scan_concurrency: 2,
            docker_bin: "docker".into(),
            vulndb_volume: "shipgate-vulndb".into(),
            git_base_url: "https://github.com".into(),
            ssrf_dev_allow: Vec::new(),
            runtime: None,
            dev_ca_file: None,
        }
    }

    #[test]
    fn static_scans_are_offline_capped_and_unprivileged() {
        let c = cfg();
        let spec = RunSpec::new(
            "opengrep",
            &c.scanner_image,
            vec!["opengrep".into(), "scan".into()],
            &c,
        )
        .mount("sg-scan-1", "/work", true);
        let a = build_args(&spec, "sg-x").unwrap().join(" ");
        for must in [
            "--rm",
            "--network none",
            "--memory 512m",
            "--memory-swap 512m",
            "--cpus 1",
            "--read-only",
            "--cap-drop ALL",
            "no-new-privileges",
            "target=/work,readonly",
            "--entrypoint opengrep shipgate-scanner-runner:latest scan",
        ] {
            assert!(a.contains(must), "missing {must} in {a}");
        }
    }

    #[test]
    fn sandbox_runtime_is_passed_through_and_validated() {
        let mut c = cfg();
        c.runtime = Some("runsc".into());
        let spec = RunSpec::new("x", &c.scanner_image, vec!["sh".into()], &c);
        let a = build_args(&spec, "sg-x").unwrap().join(" ");
        assert!(a.contains("--runtime runsc"), "{a}");
        c.runtime = Some("runsc --privileged".into());
        let spec = RunSpec::new("x", &c.scanner_image, vec!["sh".into()], &c);
        assert!(build_args(&spec, "sg-x").is_err());
        c.runtime = None;
        let spec = RunSpec::new("x", &c.scanner_image, vec!["sh".into()], &c);
        assert!(!build_args(&spec, "sg-x")
            .unwrap()
            .join(" ")
            .contains("--runtime"));
    }

    #[test]
    fn pinned_network_only_resolves_the_target() {
        let c = cfg();
        let spec =
            RunSpec::new("nuclei", &c.scanner_image, vec!["nuclei".into()], &c).net(Net::Pinned {
                host: "app.example.com".into(),
                ip: "93.184.216.34".parse().unwrap(),
            });
        let a = build_args(&spec, "sg-x").unwrap().join(" ");
        assert!(a.contains("--dns 127.0.0.1"));
        assert!(a.contains("--add-host app.example.com:93.184.216.34"));
    }

    #[test]
    fn docker_errors_are_one_capped_line() {
        assert_eq!(
            docker_message("\n  permission denied while trying to connect\nmore\n"),
            "permission denied while trying to connect"
        );
        assert_eq!(docker_message(""), "(no output)");
        assert_eq!(docker_message(&"x".repeat(1000)).len(), 300);
    }

    #[test]
    fn rejects_injection_in_names_and_env() {
        let c = cfg();
        let bad_vol = RunSpec::new("x", &c.scanner_image, vec!["sh".into()], &c).mount(
            "vol,target=/etc",
            "/work",
            false,
        );
        assert!(build_args(&bad_vol, "n").is_err());
        let bad_host =
            RunSpec::new("x", &c.scanner_image, vec!["sh".into()], &c).net(Net::Pinned {
                host: "a b:1.1.1.1 --privileged".into(),
                ip: "1.1.1.1".parse().unwrap(),
            });
        assert!(build_args(&bad_host, "n").is_err());
        let bad_env = RunSpec::new("x", &c.scanner_image, vec!["sh".into()], &c).env("K", "a\nb");
        assert!(build_args(&bad_env, "n").is_err());
    }
}
