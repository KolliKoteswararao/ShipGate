"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { api, describeError } from "./api";
import { PLAN_REQUIRED } from "./billing";
import type { FixView } from "./types";

/** Plain-English text for the error codes the fix and PR jobs record. */
const FIX_ERRORS: Record<string, string> = {
  ai_not_configured: "No Claude API key is set. Add one in Settings (or ask your ShipGate admin to set a server key).",
  ai_key_invalid: "Claude rejected the API key. Replace it in Settings.",
  ai_key_unreadable: "The saved API key could not be decrypted. Save it again in Settings.",
  ai_rate_limited: "Claude is rate-limiting this key right now. Try again in a minute.",
  ai_unavailable: "Claude could not be reached. Try again shortly.",
  ai_refused: "Claude declined to write this fix. Use the remediation steps or the copy-paste prompt instead.",
  ai_truncated: "The fix was too long to generate in one go. Use the copy-paste prompt instead.",
  ai_bad_output: "Claude returned a fix ShipGate could not read. Try again.",
  ai_request_rejected: "Claude rejected the request. The worker log says why (docker compose ... logs worker).",
  no_valid_fix: "Claude's diff still did not apply after a retry. It is shown below as a manual diff.",
  no_safe_patch: "The suggested diff touched files ShipGate never edits automatically. It is shown below for manual review.",
  file_contains_secret: "The affected file contains a secret, so it was never sent to the AI. Fix it manually with the prompt below.",
  context_too_large: "The affected code is too large to send safely. Use the copy-paste prompt instead.",
  context_unavailable: "ShipGate could not read the affected code. Re-run the scan, then try again.",
  not_fixable: "This kind of finding cannot be fixed with a code change. Follow the remediation steps.",
  no_repository: "This scan has no repository, so there is no code to fix.",
  repo_unavailable: "The repository could not be cloned. Check the GitHub App can access it.",
  sandbox_unavailable: "The fix sandbox is not available on this server. Check Docker on the worker.",
  secret_scan_unavailable: "The secret check that guards AI context could not run, so nothing was sent. Try again.",
  finding_not_found: "This finding no longer exists.",
  // PR job
  github_not_linked: "Link this project to the ShipGate GitHub App first (project page).",
  github_app_not_installed: "The ShipGate GitHub App is not installed on this repository.",
  github_app_permission: "The GitHub App needs Contents and Pull requests write access on this repository.",
  github_app_key_invalid: "The server's GitHub App private key is invalid. Ask your ShipGate admin.",
  github_no_access: "The GitHub App cannot see this repository any more. Re-link the project.",
  github_repo_moved: "The repository was renamed or moved. Update the project and re-link it.",
  github_reauth_required: "GitHub asked to sign in again. Re-link the project.",
  github_rejected: "GitHub rejected the change. Check branch protection rules, then try again.",
  github_unavailable: "GitHub could not be reached. Try again shortly.",
  patch_conflicts: "The fix no longer applies: the code changed since this scan. Re-scan, then generate a new fix.",
  patch_does_not_apply: "The fix no longer applies to the default branch. Re-scan, then generate a new fix.",
  patch_apply_failed: "Applying the fix failed in the sandbox. Try again.",
  file_too_large: "A changed file is too large to commit through the API.",
  internal_error: "Something went wrong on our side. Try again.",
};

export function fixErrorText(code: string | null | undefined): string | null {
  if (!code) return null;
  return FIX_ERRORS[code] ?? PLAN_REQUIRED[code] ?? `The job stopped (${code}).`;
}

const BUSY = new Set(["queued", "running"]);

export function fixBusy(v: FixView | null): boolean {
  return !!v && (BUSY.has(v.fix_state ?? "") || BUSY.has(v.pr_state ?? ""));
}

/**
 * The live fix/PR state of one finding. Polls while a job is queued or
 * running (2s, then backing off to 6s) and stops as soon as it settles.
 */
export function useFindingFix(findingId: string | null, enabled: boolean) {
  const [view, setView] = useState<FixView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState<"fix" | "pr" | null>(null);
  const polls = useRef(0);

  const load = useCallback(async () => {
    if (!findingId || !enabled) return null;
    try {
      const r = await api<{ finding: FixView }>(`/api/v1/findings/${findingId}`);
      setView(r.finding);
      return r.finding;
    } catch (e) {
      setError(describeError(e));
      return null;
    }
  }, [findingId, enabled]);

  useEffect(() => {
    setView(null);
    setError(null);
    polls.current = 0;
    void load();
  }, [load]);

  const busy = fixBusy(view);
  useEffect(() => {
    if (!busy) {
      polls.current = 0;
      return;
    }
    const delay = Math.min(2000 + polls.current * 500, 6000);
    const t = setTimeout(() => {
      polls.current += 1;
      void load();
    }, delay);
    return () => clearTimeout(t);
  }, [busy, view, load]);

  const run = useCallback(
    async (what: "fix" | "pr") => {
      if (!findingId) return;
      setError(null);
      setStarting(what);
      try {
        const path = what === "fix" ? "generate-fix" : "open-pr";
        await api(`/api/v1/findings/${findingId}/${path}`, { method: "POST", body: {} });
        polls.current = 0;
        await load();
      } catch (e) {
        setError(describeError(e));
      } finally {
        setStarting(null);
      }
    },
    [findingId, load],
  );

  return { view, error, starting, busy, generate: () => run("fix"), openPr: () => run("pr") };
}
