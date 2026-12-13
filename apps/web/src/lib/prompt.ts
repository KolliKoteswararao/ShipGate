import { CHECK_BY_KEY } from "./checks";
import type { Finding, Scan } from "./types";

/**
 * The copy-paste prompt for fixing a finding locally in Claude Code or Cursor.
 * Uses the AI-generated prompt when the auto-fix engine produced one;
 * otherwise builds a precise prompt from the finding itself. The proof is
 * already redacted server-side, so no secret values end up in the prompt.
 */
export function fixPrompt(f: Finding, scan: Scan | null): string {
  if (f.ai_prompt) return f.ai_prompt;
  const check = CHECK_BY_KEY[f.check_key];
  const where = f.file_path
    ? `${f.file_path}${f.line_start ? `:${f.line_start}${f.line_end && f.line_end !== f.line_start ? `-${f.line_end}` : ""}` : ""}`
    : null;
  const target = scan?.target_repo ?? scan?.target_url ?? null;
  const proof = proofText(f.redacted_proof);
  const lines = [
    `You are fixing a security issue found by ShipGate${target ? ` in ${target}` : ""}.`,
    "",
    `Check #${f.check_number} ${check?.name ?? f.check_key} (${f.severity.toUpperCase()}): ${f.title}`,
    where ? `Location: ${where}` : null,
    "",
    "Why it matters:",
    f.plain_english_impact,
    proof ? "" : null,
    proof ? "Evidence (secrets already redacted):" : null,
    proof,
    "",
    "Required fix:",
    f.remediation_steps,
    "",
    "Constraints:",
    "- Make the smallest change that removes the vulnerability; keep behaviour otherwise identical.",
    "- Do not print, log or commit any secret value. If a secret was exposed, tell me to rotate it.",
    "- Add or update a test that fails before the fix and passes after it.",
    "- Finish with a short summary and the exact command to verify the fix.",
  ];
  return lines.filter((l): l is string => l !== null).join("\n");
}

export function proofText(proof: unknown): string | null {
  if (proof === null || proof === undefined) return null;
  if (typeof proof === "object" && Object.keys(proof as object).length === 0) return null;
  try {
    return JSON.stringify(proof, null, 2);
  } catch {
    return null;
  }
}
