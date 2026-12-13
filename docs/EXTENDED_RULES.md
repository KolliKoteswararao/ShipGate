# Extended rules inside the 19 checks

After Phase 4 we compared the 19 checks with the OWASP Top 10:2025, the OWASP
Top 10 for LLM applications and public scans of AI-built apps. The gaps are
closed with our own opengrep rules (`rules/opengrep/extended_*.yaml`), so the
19 tiles, the score and the certificate stay the same. No new scanner was added.

| Reported under | New rule | What it catches |
|---|---|---|
| 1 API keys | `sg-public-ai-key`, `sg-ai-sdk-in-browser` | OpenAI/Anthropic/Gemini/… keys in `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` variables, AI SDK clients with `dangerouslyAllowBrowser` |
| 2 Env vars | `sg-dockerfile-secret-env` | Secrets baked into Docker images with `ENV`/`ARG` |
| 4 Authentication | `sg-auth-fail-open`, `sg-jwt-decode-for-auth`, `sg-cookie-insecure-flags`, `sg-session-cookie-no-flags` | Auth that lets requests through when verification throws, `jwt.decode` used for auth, cookies with `secure: false`, `SameSite=None` without `Secure`, session cookies with no flags |
| 6 Form sanitization | `sg-multer-no-limits`, `sg-uploads-served-statically`, `sg-llm-user-input-in-system-prompt` | Uploads with no size/type limits, uploads served from the app's own domain, user input inside an AI system prompt (prompt injection) |
| 9 API endpoints | `sg-express-webhook-no-signature`, `sg-next-webhook-no-signature`, `sg-ssrf-user-url`, `sg-python-ssrf-user-url`, `sg-open-redirect` | Webhooks without signature verification, server-side fetches of user-supplied URLs (SSRF), redirects to user-supplied URLs |
| 11 Security headers | `sg-script-without-sri` | CDN scripts without Subresource Integrity |
| 12 Debug mode | `sg-catch-all-error-leaks`, `sg-log-sensitive-data` | Stack traces sent to clients, passwords/tokens/auth headers written to logs |
| 13 Dependencies | `sg-gha-pull-request-target-checkout`, `sg-gha-script-injection`, `sg-gha-unpinned-action`, `sg-gha-write-all-permissions`, `sg-dockerfile-curl-pipe-shell` | GitHub Actions supply-chain risks and `curl … \| sh` in Dockerfiles |

The practice app (`fixtures/vulnerable-app`) plants one example of the main
ones, and `scripts/e2e-fixture-scan.sh` fails if any of them is missed. A unit
test (`every_opengrep_rule_names_a_real_check_and_severity`) refuses rules that
name an unknown check or severity.

## How to check it

```
cd ~/shipgate
git fetch origin && git checkout checks-expansion
bash scripts/phase2-verify.sh
```

It rebuilds the scanner image with the new rules and scans the practice app. It
must end with `PASS: all 19 checks streamed and every planted flaw was flagged`.
