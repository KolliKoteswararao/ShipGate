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
