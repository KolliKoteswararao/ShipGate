//! The auto-fix sandbox steps against a real Docker daemon and the real
//! scanner image: repomix context packing, `git apply --check`, and applying
//! a patch then reading the files back for the GitHub commit.
//!
//! Needs Docker and `shipgate-scanner-runner:latest`, so it is `#[ignore]`d
//! in the plain `cargo test` run; `scripts/phase4-verify.sh` runs it with
//! `cargo test --test autofix_sandbox -- --ignored`, where a missing daemon or
//! image fails the run instead of skipping it.

use shipgate_api::config::SandboxConfig;
use shipgate_api::engine::autofix::{
    apply_and_read, apply_check, context_has_file, pack_context, validate_diff, ApplyOutcome,
};
use shipgate_api::engine::docker_sandbox::{self, RunSpec};

fn cfg() -> SandboxConfig {
    SandboxConfig {
        scanner_image: std::env::var("SCANNER_IMAGE")
            .unwrap_or_else(|_| "shipgate-scanner-runner:latest".into()),
        auth_sim_image: "shipgate-auth-sim:latest".into(),
        scan_timeout_secs: 120,
        scan_memory_limit_mb: 512,
        scan_concurrency: 1,
        docker_bin: std::env::var("DOCKER_BIN").unwrap_or_else(|_| "docker".into()),
        vulndb_volume: "shipgate-vulndb".into(),
        git_base_url: "https://github.com".into(),
        ssrf_dev_allow: Vec::new(),
        runtime: None,
        dev_ca_file: None,
    }
}

const SERVER_JS: &str = "const express = require('express');\n\
const cors = require('cors');\n\
const app = express();\n\
app.use(cors({ origin: '*', credentials: true }));\n\
app.get('/health', (req, res) => res.json({ ok: true }));\n\
module.exports = app;\n";

const FIX_DIFF: &str = concat!(
    "--- a/src/server.js\n",
    "+++ b/src/server.js\n",
    "@@ -1,6 +1,6 @@\n",
    " const express = require('express');\n",
    " const cors = require('cors');\n",
    " const app = express();\n",
    "-app.use(cors({ origin: '*', credentials: true }));\n",
    "+app.use(cors({ origin: process.env.APP_ORIGIN, credentials: true }));\n",
    " app.get('/health', (req, res) => res.json({ ok: true }));\n",
    " module.exports = app;\n",
);

/// Builds a one-commit repository at /work/repo on a fresh volume, entirely
/// inside the sandbox image (no network, nothing from the host).
async fn fixture(cfg: &SandboxConfig, volume: &str) {
    docker_sandbox::create_volume(cfg, volume).await.unwrap();
    let script = "set -eu\n\
        mkdir -p /work/repo/src && cd /work/repo\n\
        git init --quiet -b main .\n\
        printf '%s' \"$1\" > src/server.js\n\
        printf 'const awsKey = \"%s\";\\n' \"$2\" > src/creds.js\n\
        git add . && git -c user.name=t -c user.email=t@example.invalid commit --quiet -m init\n";
    let spec = RunSpec::new(
        "fixture",
        &cfg.scanner_image,
        vec![
            "sh".into(),
            "-c".into(),
            script.into(),
            "fixture".into(),
            SERVER_JS.into(),
            // Built at runtime so this source file holds no secret-shaped string.
            format!("AKIA{}", "Z7Q3LMN4XWVB2KTR"),
        ],
        cfg,
    )
    .mount(volume, "/work", false);
    let out = docker_sandbox::run(cfg, spec).await.unwrap();
    assert!(out.success(), "fixture failed: {}", out.stderr);
}

#[tokio::test]
#[ignore = "needs Docker and the scanner image; run by scripts/phase4-verify.sh"]
async fn pack_check_and_apply_a_fix_in_the_sandbox() {
    let cfg = cfg();
    let volume = format!(
        "sg-test-autofix-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    fixture(&cfg, &volume).await;

    let result = async {
        // The file we asked for is packed verbatim; gitleaks drops the one holding a key.
        let xml = pack_context(
            &cfg,
            &volume,
            &["src/server.js".into(), "src/creds.js".into()],
        )
        .await
        .expect("repomix");
        assert!(context_has_file(&xml, "src/server.js"), "{xml}");
        assert!(xml.contains("origin: '*'"));
        assert!(
            !context_has_file(&xml, "src/creds.js"),
            "secret file packed"
        );
        assert!(
            !xml.contains("Z7Q3LMN4XWVB2KTR"),
            "secret leaked into context"
        );

        // A valid diff passes the dry run; a wrong one comes back with git's error.
        let (diff, files) = validate_diff(FIX_DIFF).expect("static validation");
        apply_check(&cfg, &volume, &diff).await.expect("clean diff");
        let bad = diff.replace("origin: '*'", "origin: 'nope'");
        let err = apply_check(&cfg, &volume, &bad).await.unwrap_err();
        assert!(err.contains("patch"), "git error: {err}");

        // Applying reads back the exact new file contents on top of HEAD.
        match apply_and_read(&cfg, &volume, &diff, &files, None)
            .await
            .expect("apply")
        {
            ApplyOutcome::Applied { parent, files } => {
                assert_eq!(parent.len(), 40);
                assert_eq!(files.len(), 1);
                assert_eq!(files[0].path, "src/server.js");
                assert!(!files[0].executable);
                let body = String::from_utf8(files[0].content.clone().unwrap()).unwrap();
                assert!(body.contains("origin: process.env.APP_ORIGIN"));
                assert!(!body.contains("origin: '*'"));
            }
            ApplyOutcome::Conflict => panic!("unexpected conflict"),
        }
        // A second apply of the same patch on the changed tree is a conflict.
        let again = apply_and_read(&cfg, &volume, &diff, &files, None)
            .await
            .expect("second apply runs");
        assert!(matches!(again, ApplyOutcome::Conflict));
    }
    .await;
    docker_sandbox::remove_volume(&cfg, &volume).await;
    result
}
