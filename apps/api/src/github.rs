//! GitHub REST client for the ShipGate GitHub App.
//!
//! * App JWTs (RS256, 9-minute lifetime) identify the App itself.
//! * Installation tokens are minted per operation, scoped to ONE repository
//!   and to `contents` + `pull_requests`; they are never stored.
//! * A user's own GitHub sign-in token is used only to prove that the user can
//!   push to a repository before it is linked to a project.
//!
//! Only the fixed GitHub API host is ever contacted (no user-supplied URLs).
//! Redirects are not followed: a renamed repository is reported, not chased.

use std::time::Duration;

use base64::Engine;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::{GithubAppConfig, Secret};

pub const GITHUB_API: &str = "https://api.github.com";
const API_VERSION: &str = "2022-11-28";

#[derive(Debug, thiserror::Error)]
pub enum GhError {
    #[error("github sign-in expired or revoked")]
    Reauth,
    #[error("no access to the repository")]
    NoAccess,
    #[error("the GitHub App is not installed on the repository")]
    NotInstalled,
    #[error("the GitHub App lacks a required permission")]
    Permission,
    #[error("repository was renamed or moved")]
    Moved,
    #[error("github rejected the request ({0})")]
    Rejected(u16),
    #[error("github unavailable ({0})")]
    Unavailable(String),
    #[error("github app signing failed")]
    Signing,
}

impl GhError {
    /// Short machine code stored on findings and shown to the frontend.
    pub fn code(&self) -> &'static str {
        match self {
            GhError::Reauth => "github_reauth_required",
            GhError::NoAccess => "github_no_access",
            GhError::NotInstalled => "github_app_not_installed",
            GhError::Permission => "github_app_permission",
            GhError::Moved => "github_repo_moved",
            GhError::Rejected(_) => "github_rejected",
            GhError::Unavailable(_) => "github_unavailable",
            GhError::Signing => "github_app_key_invalid",
        }
    }
}

impl From<reqwest::Error> for GhError {
    fn from(e: reqwest::Error) -> Self {
        // Never include the URL (it can carry query parameters).
        GhError::Unavailable(e.without_url().to_string())
    }
}

#[derive(Debug, Clone)]
pub struct GitHub {
    http: reqwest::Client,
    api: String,
    app: Option<GithubAppConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RepoMeta {
    pub default_branch: String,
    pub private: bool,
    #[serde(default)]
    pub permissions: Option<RepoPermissions>,
    pub full_name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RepoPermissions {
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub maintain: bool,
    #[serde(default)]
    pub push: bool,
}

/// One entry of a Git tree write. `sha: None` deletes the path.
#[derive(Debug, Clone, Serialize)]
pub struct TreeEntry {
    pub path: String,
    pub mode: &'static str,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub sha: Option<String>,
}

#[derive(Serialize)]
struct AppClaims<'a> {
    iat: i64,
    exp: i64,
    iss: &'a str,
}

impl GitHub {
    pub fn new(app: Option<GithubAppConfig>) -> anyhow::Result<Self> {
        Self::with_base(GITHUB_API, app)
    }

    /// Same client against another base URL (tests run a local fake GitHub).
    pub fn with_base(api: &str, app: Option<GithubAppConfig>) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .user_agent("ShipGate-GitHub-App/0.1 (+https://shipgate.dev)")
            .build()?;
        Ok(Self {
            http,
            api: api.trim_end_matches('/').to_string(),
            app,
        })
    }

    pub fn app(&self) -> Option<&GithubAppConfig> {
        self.app.as_ref()
    }

    pub fn install_url(&self) -> Option<String> {
        self.app
            .as_ref()
            .map(|a| format!("https://github.com/apps/{}/installations/new", a.slug))
    }

    fn app_jwt(&self) -> Result<String, GhError> {
        let app = self.app.as_ref().ok_or(GhError::NotInstalled)?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(app.private_key_pem.expose().as_bytes())
            .map_err(|_| GhError::Signing)?;
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
            // Backdated 60 s for clock drift; GitHub caps exp at 10 minutes.
            &AppClaims {
                iat: now - 60,
                exp: now + 540,
                iss: &app.app_id,
            },
            &key,
        )
        .map_err(|_| GhError::Signing)
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value), GhError> {
        let mut req = self
            .http
            .request(method, format!("{}{}", self.api, path))
            .bearer_auth(bearer)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        if status.is_redirection() {
            return Err(GhError::Moved);
        }
        if status.is_server_error() {
            return Err(GhError::Unavailable(format!("status {status}")));
        }
        Ok((status, value))
    }

    /// The installation of this App that covers `repo` (`owner/name`), if any.
    pub async fn repo_installation(&self, repo: &str) -> Result<Option<i64>, GhError> {
        let jwt = self.app_jwt()?;
        let (st, v) = self
            .call(
                Method::GET,
                &format!("/repos/{repo}/installation"),
                &jwt,
                None,
            )
            .await?;
        match st {
            s if s.is_success() => Ok(v["id"].as_i64().filter(|id| *id > 0)),
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::UNAUTHORIZED => Err(GhError::Signing),
            s => Err(GhError::Rejected(s.as_u16())),
        }
    }

    /// A one-hour token for exactly one repository of the installation, with
    /// write access to contents and pull requests only.
    pub async fn installation_token(
        &self,
        installation_id: i64,
        repo: &str,
    ) -> Result<Secret, GhError> {
        self.scoped_token(
            installation_id,
            repo,
            json!({ "contents": "write", "pull_requests": "write" }),
        )
        .await
    }

    /// A one-hour token for the CI Ship-Gate: read the code, write check runs
    /// and the PR summary comment. Never contents:write.
    pub async fn gate_token(&self, installation_id: i64, repo: &str) -> Result<Secret, GhError> {
        self.scoped_token(
            installation_id,
            repo,
            json!({ "contents": "read", "checks": "write", "pull_requests": "write" }),
        )
        .await
    }

    async fn scoped_token(
        &self,
        installation_id: i64,
        repo: &str,
        permissions: Value,
    ) -> Result<Secret, GhError> {
        let name = repo.split('/').nth(1).ok_or(GhError::NoAccess)?;
        let jwt = self.app_jwt()?;
        let body = json!({
            "repositories": [name],
            "permissions": permissions
        });
        let (st, v) = self
            .call(
                Method::POST,
                &format!("/app/installations/{installation_id}/access_tokens"),
                &jwt,
                Some(&body),
            )
            .await?;
        match st {
            s if s.is_success() => v["token"]
                .as_str()
                .map(Secret::new)
                .ok_or(GhError::Rejected(s.as_u16())),
            StatusCode::NOT_FOUND => Err(GhError::NotInstalled),
            StatusCode::UNPROCESSABLE_ENTITY | StatusCode::FORBIDDEN => {
                // Repo not in the installation, or permissions not granted.
                if v["message"]
                    .as_str()
                    .is_some_and(|m| m.to_ascii_lowercase().contains("permission"))
                {
                    Err(GhError::Permission)
                } else {
                    Err(GhError::NotInstalled)
                }
            }
            StatusCode::UNAUTHORIZED => Err(GhError::Signing),
            s => Err(GhError::Rejected(s.as_u16())),
        }
    }

    /// Repository metadata as seen by `token` (a user or installation token).
    pub async fn repo(&self, token: &str, repo: &str) -> Result<RepoMeta, GhError> {
        let (st, v) = self
            .call(Method::GET, &format!("/repos/{repo}"), token, None)
            .await?;
        match st {
            s if s.is_success() => {
                serde_json::from_value(v).map_err(|_| GhError::Rejected(s.as_u16()))
            }
            StatusCode::UNAUTHORIZED => Err(GhError::Reauth),
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN => Err(GhError::NoAccess),
            s => Err(GhError::Rejected(s.as_u16())),
        }
    }

    /// True when the signed-in user can push to `repo` (push, maintain or admin).
    pub async fn user_can_push(&self, user_token: &str, repo: &str) -> Result<bool, GhError> {
        let meta = self.repo(user_token, repo).await?;
        if !meta.full_name.eq_ignore_ascii_case(repo) {
            return Err(GhError::Moved);
        }
        let p = meta.permissions.unwrap_or_default();
        Ok(p.push || p.maintain || p.admin)
    }

    pub async fn branch_head(
        &self,
        token: &str,
        repo: &str,
        branch: &str,
    ) -> Result<String, GhError> {
        let (st, v) = self
            .call(
                Method::GET,
                &format!("/repos/{repo}/git/ref/heads/{branch}"),
                token,
                None,
            )
            .await?;
        ok_str(st, &v["object"]["sha"])
    }

    pub async fn commit_tree(&self, token: &str, repo: &str, sha: &str) -> Result<String, GhError> {
        let (st, v) = self
            .call(
                Method::GET,
                &format!("/repos/{repo}/git/commits/{sha}"),
                token,
                None,
            )
            .await?;
        ok_str(st, &v["tree"]["sha"])
    }

    pub async fn create_blob(
        &self,
        token: &str,
        repo: &str,
        content: &[u8],
    ) -> Result<String, GhError> {
        let body = json!({
            "content": base64::engine::general_purpose::STANDARD.encode(content),
            "encoding": "base64"
        });
        let (st, v) = self
            .call(
                Method::POST,
                &format!("/repos/{repo}/git/blobs"),
                token,
                Some(&body),
            )
            .await?;
        ok_str(st, &v["sha"])
    }

    pub async fn create_tree(
        &self,
        token: &str,
        repo: &str,
        base_tree: &str,
        entries: &[TreeEntry],
    ) -> Result<String, GhError> {
        let body = json!({ "base_tree": base_tree, "tree": entries });
        let (st, v) = self
            .call(
                Method::POST,
                &format!("/repos/{repo}/git/trees"),
                token,
                Some(&body),
            )
            .await?;
        ok_str(st, &v["sha"])
    }

    pub async fn create_commit(
        &self,
        token: &str,
        repo: &str,
        message: &str,
        tree: &str,
        parent: &str,
    ) -> Result<String, GhError> {
        let body = json!({ "message": message, "tree": tree, "parents": [parent] });
        let (st, v) = self
            .call(
                Method::POST,
                &format!("/repos/{repo}/git/commits"),
                token,
                Some(&body),
            )
            .await?;
        ok_str(st, &v["sha"])
    }

    /// Points `refs/heads/<branch>` at `sha`, creating it or (it is always one
    /// of our own `shipgate/fix-*` branches) moving it.
    pub async fn upsert_branch(
        &self,
        token: &str,
        repo: &str,
        branch: &str,
        sha: &str,
    ) -> Result<(), GhError> {
        let body = json!({ "ref": format!("refs/heads/{branch}"), "sha": sha });
        let (st, _) = self
            .call(
                Method::POST,
                &format!("/repos/{repo}/git/refs"),
                token,
                Some(&body),
            )
            .await?;
        if st.is_success() {
            return Ok(());
        }
        if st != StatusCode::UNPROCESSABLE_ENTITY {
            return Err(status_err(st));
        }
        let body = json!({ "sha": sha, "force": true });
        let (st, _) = self
            .call(
                Method::PATCH,
                &format!("/repos/{repo}/git/refs/heads/{branch}"),
                token,
                Some(&body),
            )
            .await?;
        if st.is_success() {
            Ok(())
        } else {
            Err(status_err(st))
        }
    }

    /// Opens a pull request, or returns the open one for the same branch.
    pub async fn open_pull_request(
        &self,
        token: &str,
        repo: &str,
        branch: &str,
        base: &str,
        title: &str,
        body: &str,
    ) -> Result<String, GhError> {
        let req = json!({
            "title": title, "head": branch, "base": base, "body": body,
            "maintainer_can_modify": true
        });
        let (st, v) = self
            .call(
                Method::POST,
                &format!("/repos/{repo}/pulls"),
                token,
                Some(&req),
            )
            .await?;
        if st.is_success() {
            return ok_str(st, &v["html_url"]);
        }
        if st != StatusCode::UNPROCESSABLE_ENTITY {
            return Err(status_err(st));
        }
        let owner = repo.split('/').next().unwrap_or_default();
        let (st, v) = self
            .call(
                Method::GET,
                &format!("/repos/{repo}/pulls?state=open&head={owner}:{branch}"),
                token,
                None,
            )
            .await?;
        if st.is_success() {
            if let Some(url) = v.get(0).and_then(|p| p["html_url"].as_str()) {
                return Ok(url.to_string());
            }
        }
        Err(GhError::Rejected(422))
    }
}

/// Check-run text that GitHub renders on the PR's Checks tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckOutput {
    pub title: String,
    pub summary: String,
}

/// Marks our PR comment so re-runs edit it instead of adding new ones.
pub const GATE_COMMENT_MARKER: &str = "<!-- shipgate-ship-gate -->";

impl GitHub {
    /// Starts an in-progress check run on `head_sha`; returns its id.
    pub async fn create_check_run(
        &self,
        token: &str,
        repo: &str,
        head_sha: &str,
        details_url: &str,
        external_id: &str,
    ) -> Result<i64, GhError> {
        let body = json!({
            "name": "ShipGate Ship-Gate",
            "head_sha": head_sha,
            "status": "in_progress",
            "details_url": details_url,
            "external_id": external_id,
            "started_at": now_rfc3339(),
        });
        let (st, v) = self
            .call(
                Method::POST,
                &format!("/repos/{repo}/check-runs"),
                token,
                Some(&body),
            )
            .await?;
        if !st.is_success() {
            return Err(status_err(st));
        }
        v["id"].as_i64().ok_or(GhError::Rejected(st.as_u16()))
    }

    /// Completes a check run. `conclusion`: success, failure or neutral.
    pub async fn complete_check_run(
        &self,
        token: &str,
        repo: &str,
        id: i64,
        conclusion: &str,
        output: &CheckOutput,
    ) -> Result<(), GhError> {
        let body = json!({
            "status": "completed",
            "conclusion": conclusion,
            "completed_at": now_rfc3339(),
            "output": { "title": output.title, "summary": output.summary },
        });
        let (st, _) = self
            .call(
                Method::PATCH,
                &format!("/repos/{repo}/check-runs/{id}"),
                token,
                Some(&body),
            )
            .await?;
        if st.is_success() {
            Ok(())
        } else {
            Err(status_err(st))
        }
    }

    /// Creates or updates ShipGate's single summary comment on a PR.
    pub async fn upsert_pr_comment(
        &self,
        token: &str,
        repo: &str,
        pr: u32,
        body: &str,
    ) -> Result<(), GhError> {
        let text = format!("{GATE_COMMENT_MARKER}\n{body}");
        let (st, v) = self
            .call(
                Method::GET,
                &format!("/repos/{repo}/issues/{pr}/comments?per_page=100"),
                token,
                None,
            )
            .await?;
        if !st.is_success() {
            return Err(status_err(st));
        }
        let existing = v.as_array().into_iter().flatten().find(|c| {
            c["performed_via_github_app"].is_object()
                && c["body"]
                    .as_str()
                    .is_some_and(|b| b.starts_with(GATE_COMMENT_MARKER))
        });
        let (method, path) = match existing.and_then(|c| c["id"].as_i64()) {
            Some(id) => (Method::PATCH, format!("/repos/{repo}/issues/comments/{id}")),
            None => (Method::POST, format!("/repos/{repo}/issues/{pr}/comments")),
        };
        let (st, _) = self
            .call(method, &path, token, Some(&json!({ "body": text })))
            .await?;
        if st.is_success() {
            Ok(())
        } else {
            Err(status_err(st))
        }
    }
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

fn status_err(st: StatusCode) -> GhError {
    match st {
        StatusCode::UNAUTHORIZED => GhError::Reauth,
        StatusCode::FORBIDDEN => GhError::Permission,
        StatusCode::NOT_FOUND => GhError::NoAccess,
        s => GhError::Rejected(s.as_u16()),
    }
}

fn ok_str(st: StatusCode, v: &Value) -> Result<String, GhError> {
    if !st.is_success() {
        return Err(status_err(st));
    }
    v.as_str()
        .map(str::to_string)
        .ok_or(GhError::Rejected(st.as_u16()))
}

/// Our fix branch for a finding: `shipgate/fix-<check_key>-<first 8 hex>`.
pub fn fix_branch(check_key: &str, finding_id: uuid::Uuid) -> String {
    let short: String = finding_id.simple().to_string().chars().take(8).collect();
    format!("shipgate/fix-{check_key}-{short}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fix_branch_matches_the_database_rule() {
        let id = uuid::Uuid::parse_str("1a2b3c4d-0000-4000-8000-000000000000").unwrap();
        assert_eq!(
            fix_branch("security_headers", id),
            "shipgate/fix-security_headers-1a2b3c4d"
        );
    }

    #[test]
    fn errors_have_stable_codes() {
        assert_eq!(GhError::Reauth.code(), "github_reauth_required");
        assert_eq!(GhError::NotInstalled.code(), "github_app_not_installed");
        assert!(GhError::Rejected(422).code().len() <= 64);
    }
}
