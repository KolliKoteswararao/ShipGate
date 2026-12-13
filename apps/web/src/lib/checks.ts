import type { CheckStatus, Finding, Severity } from "./types";

export interface CheckMeta {
  number: number;
  key: string;
  name: string;
  blurb: string;
}

// The 19 checks, in order (mirrors CheckKey in apps/api/src/engine/types.rs).
export const CHECKS: readonly CheckMeta[] = [
  { number: 1, key: "api_keys", name: "Hidden API Keys", blurb: "Secret keys in source and client bundles" },
  { number: 2, key: "env_vars", name: "ENV Variable Hygiene", blurb: "Tracked .env files and client-side secrets" },
  { number: 3, key: "admin_routes", name: "Hidden Admin Routes", blurb: "Admin and debug surfaces without auth" },
  { number: 4, key: "authentication", name: "Proper Authentication", blurb: "Cookies, JWTs, OAuth state and PKCE" },
  { number: 5, key: "access_control", name: "Access Control", blurb: "Live 2-user BOLA / IDOR / RLS simulation" },
  { number: 6, key: "form_sanitization", name: "Form Input Sanitization", blurb: "Schema validation on every mutation" },
  { number: 7, key: "xss_protection", name: "XSS Protection", blurb: "Unsafe HTML sinks and CSP gaps" },
  { number: 8, key: "rate_limiting", name: "Rate Limiting", blurb: "Burst probe for 429 + Retry-After" },
  { number: 9, key: "api_endpoints", name: "API Endpoint Security", blurb: "Mass assignment, introspection, limits" },
  { number: 10, key: "cors_settings", name: "CORS Settings", blurb: "Hostile-origin preflight probe" },
  { number: 11, key: "security_headers", name: "Security Headers", blurb: "HSTS, CSP, framing and sniffing" },
  { number: 12, key: "debug_mode", name: "Debug Mode Disabled", blurb: "Stack traces, source maps, debug UIs" },
  { number: 13, key: "dependencies", name: "Dependencies & Slopsquatting", blurb: "Known CVEs and hallucinated packages" },
  { number: 14, key: "unused_bloat", name: "Unused Code & Bloat", blurb: "Dead packages and demo endpoints" },
  { number: 15, key: "exposed_files", name: "Exposed Sensitive Files", blurb: ".env, .git, dumps and backups" },
  { number: 16, key: "database_security", name: "Database Security", blurb: "Injectable SQL and insecure DB URLs" },
  { number: 17, key: "password_hashing", name: "Password Hashing", blurb: "Plaintext, MD5, SHA-1, weak bcrypt" },
  { number: 18, key: "git_secrets", name: "Git History Secrets", blurb: "Secrets recoverable from any commit" },
  { number: 19, key: "full_audit", name: "Full Pre-Flight Audit", blurb: "Ship-Readiness Score and verdict" },
] as const;

export const CHECK_BY_KEY: Record<string, CheckMeta> = Object.fromEntries(CHECKS.map((c) => [c.key, c]));

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const STATUS_RANK: Record<CheckStatus, number> = { fail: 3, warn: 2, pass: 1, skipped: 0 };

export function worseSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

export function severityRank(s: Severity): number {
  return SEVERITY_RANK[s];
}

/** A check's overall result from its findings: the worst status, and the worst
 *  severity among the findings that have that status. */
export function summarize(findings: Finding[]): { status: CheckStatus; severity: Severity; count: number } | null {
  if (findings.length === 0) return null;
  let status: CheckStatus = "skipped";
  for (const f of findings) if (STATUS_RANK[f.status] > STATUS_RANK[status]) status = f.status;
  let severity: Severity = "info";
  for (const f of findings) if (f.status === status) severity = worseSeverity(severity, f.severity);
  const count = findings.filter((f) => f.status === "fail" || f.status === "warn").length;
  return { status, severity, count };
}

/** Findings sorted worst first: failures, then warnings, by severity. */
export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) => STATUS_RANK[b.status] - STATUS_RANK[a.status] || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity],
  );
}

export function gradeTone(grade: string | null | undefined, blocked: boolean): "pass" | "warn" | "crit" | "idle" {
  if (!grade) return "idle";
  if (blocked) return "crit";
  if (grade === "A+" || grade === "A" || grade === "B") return "pass";
  if (grade === "C") return "warn";
  return "crit";
}
