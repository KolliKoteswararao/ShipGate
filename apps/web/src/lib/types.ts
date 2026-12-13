// Wire types for the ShipGate API (apps/api). Field names match the JSON exactly.

export type CheckStatus = "pass" | "fail" | "warn" | "skipped";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type ScanStatus = "queued" | "running" | "completed" | "failed";
export type Grade = "A+" | "A" | "B" | "C" | "D" | "F";

export interface Scan {
  id: string;
  org_id: string | null;
  project_id: string | null;
  target_url: string | null;
  target_repo: string | null;
  commit_sha: string | null;
  scan_mode: "guest" | "full" | "pr_gate" | "reverify";
  status: ScanStatus;
  score: number | null;
  grade: Grade | null;
  launch_blocked: boolean;
  error_code: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface Finding {
  id: string;
  check_number: number;
  check_key: string;
  status: CheckStatus;
  severity: Severity;
  title: string;
  plain_english_impact: string;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  redacted_proof: unknown;
  remediation_steps: string;
  ai_diff: string | null;
  ai_prompt: string | null;
  fix_pr_url: string | null;
}

export interface ScanDetail {
  scan: Scan;
  findings: Finding[];
}

export interface Accepted {
  scan_id: string;
  status: "queued";
  stream_url: string;
}

// ---- SSE events (apps/api/src/engine/events.rs) ---------------------------

export type ScanEvent =
  | { type: "scan_started"; scan_id: string; checks: number; ts: string }
  | { type: "check_started"; check_number: number; check_key: string; message: string; ts: string }
  | { type: "telemetry_log"; check_key: string; line: string; ts: string }
  | {
      type: "check_completed";
      check_number: number;
      check_key: string;
      status: CheckStatus;
      severity: Severity;
      finding_id: string | null;
      finding_count: number;
      running_score: number;
      ts: string;
    }
  | {
      type: "scan_completed";
      score: number | null;
      grade: Grade | null;
      launch_blocked: boolean;
      critical_count?: number;
      high_count?: number;
      duration_ms?: number;
      replayed_from?: "database";
    }
  | { type: "scan_failed"; error: string | null; ts?: string; replayed_from?: "database" };

// ---- Auth, orgs, projects --------------------------------------------------

export interface User {
  id: string;
  email: string;
  name: string | null;
  email_verified: boolean;
}

export interface Org {
  id: string;
  name: string;
  slug: string;
  plan_tier: "free" | "solo" | "agency";
  role: "owner" | "admin" | "member";
}

export interface Me {
  user: User;
  organizations: Org[];
}

export interface ProjectSummary {
  id: string;
  name: string;
  slug: string;
  repo_full_name: string | null;
  staging_url: string | null;
  badge_public: boolean;
  latest_scan_id: string | null;
  latest_status: ScanStatus | null;
  latest_score: number | null;
  latest_grade: Grade | null;
  latest_launch_blocked: boolean | null;
  latest_completed_at: string | null;
}

export interface Project {
  id: string;
  org_id: string;
  name: string;
  slug: string;
  repo_full_name: string | null;
  staging_url: string | null;
  badge_public: boolean;
  ci_gate_enabled: boolean;
  created_at: string;
}

export interface Streak {
  days_without_secret_leak: number | null;
  critical_blocked: number;
}

export interface HistoryPoint {
  scan_id: string;
  commit_sha: string | null;
  score: number | null;
  grade: Grade | null;
  launch_blocked: boolean;
  completed_at: string | null;
}

export interface ScanSummary {
  id: string;
  project_id: string | null;
  target_url: string | null;
  target_repo: string | null;
  status: ScanStatus;
  score: number | null;
  grade: Grade | null;
  launch_blocked: boolean;
  created_at: string;
  completed_at: string | null;
}

// ---- Phase 4: auto-fix, GitHub App, settings, certificates -----------------

export type FixState = "queued" | "running" | "ready" | "manual" | "failed";
export type PrState = "queued" | "running" | "opened" | "failed";

/** GET /api/v1/findings/:id */
export interface FixView {
  id: string;
  scan_id: string;
  check_key: string;
  status: CheckStatus;
  ai_diff: string | null;
  ai_prompt: string | null;
  ai_explanation: string | null;
  ai_verification: string | null;
  ai_diff_valid: boolean;
  ai_model: string | null;
  fix_state: FixState | null;
  fix_error: string | null;
  fix_generated_at: string | null;
  pr_state: PrState | null;
  pr_error: string | null;
  pr_branch: string | null;
  fix_pr_url: string | null;
  github_linked: boolean;
}

export interface GithubStatus {
  configured: boolean;
  install_url: string | null;
  linked: boolean;
  linked_at: string | null;
}

export interface OrgSettings {
  ai: { model: string; org_key: boolean; server_key: boolean };
  branding_active: boolean;
  github: { configured: boolean; install_url: string | null; account_connected: boolean };
  role: Org["role"];
  settings: {
    id: string;
    name: string;
    plan_tier: Org["plan_tier"];
    agency_brand_name: string | null;
    agency_logo_url: string | null;
    ai_key_configured: boolean;
  };
}

export interface CertificateCheck {
  n: number;
  key: string;
  status: CheckStatus;
}

export interface CertificatePayload {
  v: number;
  kind: string;
  scan_id: string;
  issuer: string;
  project: string | null;
  target_repo: string | null;
  target_url: string | null;
  commit_sha: string | null;
  score: number;
  grade: Grade;
  launch_blocked: boolean;
  verdict: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  checks: CertificateCheck[];
  completed_at: string;
}

/** GET /api/v1/certificates/:id (public) */
export interface CertificateVerify {
  certificate_id: string;
  algorithm: string;
  key_id: string;
  public_key: string;
  issued_at: string;
  payload: CertificatePayload;
  payload_sha256: string;
  signature: string;
  valid: boolean;
}
