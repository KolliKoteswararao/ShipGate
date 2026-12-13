//! The GitHub and Claude clients against local fake servers: the exact
//! requests they send, and how they read each kind of answer. Nothing here
//! reaches the network; the fakes only exist in this test binary.

use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use shipgate_api::config::Secret;
use shipgate_api::engine::autofix::{AiError, Claude};
use shipgate_api::github::{GhError, GitHub};

type Log = Arc<Mutex<Vec<(String, Value)>>>;

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

fn record(log: &Log, what: impl Into<String>, body: Value) {
    log.lock().unwrap().push((what.into(), body));
}

fn fake_github(log: Log) -> Router {
    Router::new()
        .route(
            "/repos/{owner}/{name}",
            get(|Path((o, n)): Path<(String, String)>, h: HeaderMap| async move {
                if h["authorization"] != "Bearer user-token" {
                    return (StatusCode::UNAUTHORIZED, Json(json!({})));
                }
                let push = n == "writable";
                (
                    StatusCode::OK,
                    Json(json!({
                        "full_name": format!("{o}/{n}"), "default_branch": "main",
                        "private": true, "permissions": {"push": push, "maintain": false, "admin": false}
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{name}/git/blobs",
            post(|State(log): State<Log>, Json(b): Json<Value>| async move {
                record(&log, "blob", b);
                (StatusCode::CREATED, Json(json!({"sha": "blobsha"})))
            }),
        )
        .route(
            "/repos/{owner}/{name}/git/refs",
            post(|State(log): State<Log>, Json(b): Json<Value>| async move {
                record(&log, "create-ref", b);
                // The branch already exists from an earlier attempt.
                (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"message": "Reference already exists"})))
            }),
        )
        .route(
            "/repos/{owner}/{name}/git/refs/heads/{*branch}",
            patch(
                |State(log): State<Log>, Path((_, _, branch)): Path<(String, String, String)>, Json(b): Json<Value>| async move {
                    record(&log, format!("move-ref {branch}"), b);
                    (StatusCode::OK, Json(json!({})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{name}/pulls",
            post(|State(log): State<Log>, Json(b): Json<Value>| async move {
                record(&log, "create-pr", b);
                (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"message": "A pull request already exists"})))
            })
            .get(|State(log): State<Log>, Query(q): Query<Value>| async move {
                record(&log, "list-prs", q);
                Json(json!([{"html_url": "https://github.com/o/writable/pull/7"}]))
            }),
        )
        .with_state(log)
}

#[tokio::test]
async fn github_client_reuses_existing_branch_and_pull_request() {
    let log: Log = Arc::default();
    let base = serve(fake_github(log.clone())).await;
    let gh = GitHub::with_base(&base, None).unwrap();

    assert!(gh.user_can_push("user-token", "o/writable").await.unwrap());
    assert!(!gh.user_can_push("user-token", "o/readonly").await.unwrap());
    assert!(matches!(
        gh.user_can_push("expired", "o/writable").await,
        Err(GhError::Reauth)
    ));

    assert_eq!(
        gh.create_blob("inst", "o/writable", b"fixed\n")
            .await
            .unwrap(),
        "blobsha"
    );
    gh.upsert_branch(
        "inst",
        "o/writable",
        "shipgate/fix-cors_settings-0123abcd",
        "c0ffee",
    )
    .await
    .unwrap();
    let url = gh
        .open_pull_request(
            "inst",
            "o/writable",
            "shipgate/fix-cors_settings-0123abcd",
            "main",
            "t",
            "b",
        )
        .await
        .unwrap();
    assert_eq!(url, "https://github.com/o/writable/pull/7");

    let log = log.lock().unwrap();
    let names: Vec<&str> = log.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "blob",
            "create-ref",
            "move-ref shipgate/fix-cors_settings-0123abcd",
            "create-pr",
            "list-prs"
        ]
    );
    assert_eq!(
        log[0].1,
        json!({"content": "Zml4ZWQK", "encoding": "base64"})
    );
    assert_eq!(log[2].1, json!({"sha": "c0ffee", "force": true}));
    assert_eq!(log[3].1["head"], "shipgate/fix-cors_settings-0123abcd");
    assert_eq!(log[3].1["base"], "main");
    assert_eq!(log[4].1["head"], "o:shipgate/fix-cors_settings-0123abcd");
    assert_eq!(log[4].1["state"], "open");
}

#[tokio::test]
async fn github_client_without_app_config_reports_not_installed() {
    let gh = GitHub::with_base("http://127.0.0.1:9", None).unwrap();
    assert!(gh.install_url().is_none());
    assert!(matches!(
        gh.repo_installation("o/r").await,
        Err(GhError::NotInstalled)
    ));
}

const FIX: &str = r#"{"plain_english_explanation":"Restrict CORS.","unified_git_diff":"--- a/x\n+++ b/x\n","verification_step":"curl -I","claude_cursor_prompt":"Fix CORS."}"#;

fn fake_claude(log: Log) -> Router {
    Router::new()
        .route(
            "/v1/messages",
            post(|State(log): State<Log>, h: HeaderMap, Json(b): Json<Value>| async move {
                let key = h["x-api-key"].to_str().unwrap().to_string();
                record(
                    &log,
                    format!(
                        "{} {}",
                        h["anthropic-version"].to_str().unwrap(),
                        h["anthropic-beta"].to_str().unwrap()
                    ),
                    b,
                );
                match key.as_str() {
                    "sk-ant-bad" => (StatusCode::UNAUTHORIZED, Json(json!({"type": "error"}))),
                    "sk-ant-busy" => (StatusCode::TOO_MANY_REQUESTS, Json(json!({"type": "error"}))),
                    "sk-ant-refuse" => (
                        StatusCode::OK,
                        Json(json!({"stop_reason": "refusal", "content": []})),
                    ),
                    "sk-ant-long" => (
                        StatusCode::OK,
                        Json(json!({"stop_reason": "max_tokens", "content": [{"type": "text", "text": "{\"plain"}]})),
                    ),
                    _ => (
                        StatusCode::OK,
                        Json(json!({
                            "stop_reason": "end_turn",
                            "content": [
                                {"type": "thinking", "thinking": "", "signature": "sig"},
                                {"type": "text", "text": FIX}
                            ]
                        })),
                    ),
                }
            }),
        )
        .with_state(log)
}

#[tokio::test]
async fn claude_client_sends_structured_request_and_reads_every_outcome() {
    let log: Log = Arc::default();
    let base = serve(fake_claude(log.clone())).await;
    let claude = Claude::with_base(&base).unwrap();
    let msgs = [json!({"role": "user", "content": "fix it"})];

    let (fix, content) = claude
        .generate(&Secret::new("sk-ant-good"), "claude-sonnet-5-5", &msgs)
        .await
        .unwrap();
    assert_eq!(fix.verification_step, "curl -I");
    // The assistant content comes back whole, thinking block included, so a
    // retry can pass it back unchanged.
    assert_eq!(content[0]["type"], "thinking");
    assert_eq!(content.as_array().unwrap().len(), 2);

    for (key, want) in [
        ("sk-ant-bad", "ai_key_invalid"),
        ("sk-ant-busy", "ai_rate_limited"),
        ("sk-ant-refuse", "ai_refused"),
        ("sk-ant-long", "ai_truncated"),
    ] {
        let err: AiError = claude
            .generate(&Secret::new(key), "claude-sonnet-5-5", &msgs)
            .await
            .unwrap_err();
        assert_eq!(err.code(), want, "{key}");
    }

    let log = log.lock().unwrap();
    let (headers, body) = &log[0];
    assert_eq!(headers, "2026-10-21 server-side-fallback-2026-07-01");
    assert_eq!(body["model"], "claude-sonnet-5-5");
    assert_eq!(body["fallbacks"], "default");
    assert_eq!(body["output_config"]["format"]["type"], "json_schema");
    assert_eq!(
        body["output_config"]["format"]["schema"]["required"],
        json!([
            "plain_english_explanation",
            "unified_git_diff",
            "verification_step",
            "claude_cursor_prompt"
        ])
    );
    assert!(body.get("temperature").is_none());
}
