"use client";

import { AnimatePresence, motion } from "framer-motion";
import { Check, Copy, ExternalLink, FileCode2, GitPullRequest, RotateCw, ShieldCheck, Terminal, Wand2, X } from "lucide-react";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { CHECK_BY_KEY, sortFindings } from "@/lib/checks";
import { fixPrompt, proofText } from "@/lib/prompt";
import type { Finding, Scan } from "@/lib/types";
import { DiffView } from "./DiffView";
import type { TileState } from "./BentoSecurityMatrix";
import { Button, buttonClass, cn, SeverityBadge, Spinner } from "./ui";

type Tab = "attacker" | "diff" | "prompt";

export function FindingDrawer({
  checkKey,
  findings,
  scan,
  tile,
  reverify,
  onClose,
}: {
  checkKey: string | null;
  findings: Finding[];
  scan: Scan | null;
  tile: TileState | undefined;
  reverify: {
    allowed: boolean;
    reason: "guest" | "not_member" | "running" | "full_audit" | null;
    busy: boolean;
    error: string | null;
    run: () => void;
  };
  onClose: () => void;
}) {
  const open = checkKey !== null;
  const check = checkKey ? CHECK_BY_KEY[checkKey] : undefined;
  const sorted = sortFindings(findings);
  const actionable = sorted.filter((f) => f.status === "fail" || f.status === "warn");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("attacker");
  const panel = useRef<HTMLDivElement>(null);
  const lastFocus = useRef<HTMLElement | null>(null);

  const selected = sorted.find((f) => f.id === selectedId) ?? actionable[0] ?? sorted[0] ?? null;

  useEffect(() => {
    setSelectedId(null);
    setTab("attacker");
  }, [checkKey]);

  // Focus management: move focus in, trap Tab, restore on close, Esc closes.
  useEffect(() => {
    if (!open) return;
    lastFocus.current = document.activeElement as HTMLElement | null;
    const t = setTimeout(() => panel.current?.querySelector<HTMLElement>("[data-autofocus]")?.focus(), 50);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (e.key !== "Tab" || !panel.current) return;
      const els = panel.current.querySelectorAll<HTMLElement>('a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])');
      if (els.length === 0) return;
      const first = els[0]!;
      const last = els[els.length - 1]!;
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      clearTimeout(t);
      window.removeEventListener("keydown", onKey);
      lastFocus.current?.focus?.();
    };
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <>
          <motion.div
            className="fixed inset-0 z-40 bg-black/50 backdrop-blur-[2px]"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            aria-hidden
          />
          <motion.aside
            ref={panel}
            role="dialog"
            aria-modal="true"
            aria-labelledby="drawer-title"
            className="fixed inset-y-0 right-0 z-50 flex w-full max-w-2xl flex-col border-l border-line bg-bg shadow-2xl"
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ type: "spring", stiffness: 320, damping: 34 }}
          >
            <header className="flex items-start gap-3 border-b border-line px-5 py-4">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2 font-mono text-xs text-faint">
                  <span>Check #{check?.number}</span>
                  {tile?.phase === "done" && tile.status && (
                    <span className={cn("font-semibold uppercase", tile.status === "fail" ? "text-crit" : tile.status === "warn" ? "text-warn" : tile.status === "pass" ? "text-pass" : "")}>
                      {tile.status}
                    </span>
                  )}
                  {tile?.phase === "running" && <span className="text-fix">scanning…</span>}
                </div>
                <h2 id="drawer-title" className="mt-1 text-lg font-semibold">
                  {check?.name}
                </h2>
                <p className="text-sm text-muted">{check?.blurb}</p>
              </div>
              <button
                type="button"
                data-autofocus
                onClick={onClose}
                className="grid size-9 place-items-center rounded-lg text-muted hover:bg-hover hover:text-fg"
                aria-label="Close"
              >
                <X className="size-4" />
              </button>
            </header>

            {sorted.length > 1 && (
              <div className="flex gap-2 overflow-x-auto border-b border-line px-5 py-3">
                {sorted.map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setSelectedId(f.id)}
                    className={cn(
                      "flex max-w-64 shrink-0 items-center gap-2 rounded-lg border px-2.5 py-1.5 text-left text-xs transition-colors",
                      selected?.id === f.id ? "border-fg/30 bg-hover" : "border-line text-muted hover:text-fg",
                    )}
                  >
                    <SeverityBadge severity={f.severity} />
                    <span className="truncate">{f.title}</span>
                  </button>
                ))}
              </div>
            )}

            <div className="flex gap-1 border-b border-line px-5" role="tablist">
              {(
                [
                  ["attacker", "Attacker View", Terminal],
                  ["diff", "Auto-Fix Diff", FileCode2],
                  ["prompt", "Fix Prompt", Wand2],
                ] as const
              ).map(([t, label, Icon]) => (
                <button
                  key={t}
                  type="button"
                  role="tab"
                  aria-selected={tab === t}
                  onClick={() => setTab(t)}
                  className={cn(
                    "-mb-px flex items-center gap-2 border-b-2 px-3 py-2.5 text-sm transition-colors",
                    tab === t ? "border-fix text-fg" : "border-transparent text-muted hover:text-fg",
                  )}
                >
                  <Icon className="size-4" />
                  {label}
                </button>
              ))}
            </div>

            <div className="flex-1 overflow-y-auto px-5 py-5">
              {!selected ? (
                <EmptyState tile={tile} />
              ) : tab === "attacker" ? (
                <AttackerView f={selected} />
              ) : tab === "diff" ? (
                <DiffTab f={selected} />
              ) : (
                <PromptTab f={selected} scan={scan} />
              )}
            </div>

            <footer className="border-t border-line bg-surface/80 px-5 py-3 backdrop-blur">
              {reverify.error && <p className="mb-2 text-xs text-crit" role="alert">{reverify.error}</p>}
              <div className="flex flex-wrap items-center gap-2">
                {selected?.fix_pr_url ? (
                  <a href={selected.fix_pr_url} target="_blank" rel="noopener noreferrer" className={buttonClass("fix")}>
                    <GitPullRequest className="size-4" /> View fix pull request <ExternalLink className="size-3.5" />
                  </a>
                ) : (
                  <Button variant="fix" disabled title="Available once an auto-fix diff has been generated and validated for this finding">
                    <GitPullRequest className="size-4" /> Open 1-Click GitHub Fix PR
                  </Button>
                )}
                {reverify.reason === "guest" || reverify.reason === "not_member" ? (
                  <Link href={`/auth/signin?next=${encodeURIComponent(`/scan/${scan?.id ?? ""}`)}`} className={buttonClass("outline")}>
                    <RotateCw className="size-4" /> Sign in to re-verify
                  </Link>
                ) : reverify.reason !== "full_audit" ? (
                  <Button onClick={reverify.run} disabled={!reverify.allowed || reverify.busy}>
                    {reverify.busy ? <Spinner /> : <RotateCw className="size-4" />}
                    {reverify.busy ? "Re-verifying…" : "Re-Verify This Check"}
                  </Button>
                ) : null}
                {reverify.reason === "guest" && (
                  <span className="text-xs text-faint">Guest scans are read-only. Scan from your account to re-verify fixes.</span>
                )}
              </div>
            </footer>
          </motion.aside>
        </>
      )}
    </AnimatePresence>
  );
}

function EmptyState({ tile }: { tile: TileState | undefined }) {
  if (!tile || tile.phase !== "done") {
    return (
      <div className="grid place-items-center py-16 text-center text-sm text-muted">
        <Spinner className="mb-3 size-5 text-fix" />
        This check is still running. Its findings appear here the moment it finishes.
      </div>
    );
  }
  return (
    <div className="grid place-items-center py-16 text-center text-sm text-muted">
      <ShieldCheck className="mb-3 size-6 text-pass" />
      Nothing to report for this check.
    </div>
  );
}

function AttackerView({ f }: { f: Finding }) {
  const proof = proofText(f.redacted_proof);
  return (
    <div className="space-y-5">
      <div>
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <SeverityBadge severity={f.severity} />
          <span className={cn("font-mono text-xs font-semibold uppercase", f.status === "fail" ? "text-crit" : f.status === "warn" ? "text-warn" : f.status === "pass" ? "text-pass" : "text-faint")}>
            {f.status}
          </span>
        </div>
        <h3 className="text-base font-semibold">{f.title}</h3>
        {f.file_path && (
          <p className="mt-1 font-mono text-xs text-muted">
            {f.file_path}
            {f.line_start ? `:${f.line_start}${f.line_end && f.line_end !== f.line_start ? `-${f.line_end}` : ""}` : ""}
          </p>
        )}
      </div>
      <section>
        <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-faint">What an attacker can do</h4>
        <p className="text-sm leading-relaxed">{f.plain_english_impact}</p>
      </section>
      {proof && (
        <section>
          <h4 className="mb-1.5 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-faint">
            Live proof <span className="font-normal normal-case tracking-normal">(secrets and personal data redacted)</span>
          </h4>
          <div className="overflow-hidden rounded-xl border border-white/5 bg-term">
            <div className="flex items-center gap-1.5 border-b border-white/5 px-3 py-2">
              <span className="size-2.5 rounded-full bg-red-500/70" />
              <span className="size-2.5 rounded-full bg-amber-500/70" />
              <span className="size-2.5 rounded-full bg-emerald-500/70" />
              <span className="ml-2 font-mono text-[11px] text-zinc-500">attacker@shipgate-sandbox</span>
            </div>
            <pre className="max-h-80 overflow-auto p-4 font-mono text-[12px] leading-relaxed text-emerald-300">{proof}</pre>
          </div>
        </section>
      )}
      <section>
        <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-faint">How to fix it</h4>
        <p className="whitespace-pre-wrap text-sm leading-relaxed text-muted">{f.remediation_steps}</p>
      </section>
    </div>
  );
}

function DiffTab({ f }: { f: Finding }) {
  if (f.ai_diff) return <DiffView diff={f.ai_diff} />;
  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-dashed border-line p-5 text-sm">
        <p className="font-medium">No auto-fix diff for this finding yet.</p>
        <p className="mt-1 text-muted">
          Auto-fix diffs are validated with <code className="font-mono text-xs">git apply --check</code> before they are shown. Until
          one exists, follow these steps or copy the fix prompt into Claude Code or Cursor.
        </p>
      </div>
      <section>
        <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-faint">Remediation steps</h4>
        <p className="whitespace-pre-wrap text-sm leading-relaxed">{f.remediation_steps}</p>
      </section>
    </div>
  );
}

function PromptTab({ f, scan }: { f: Finding; scan: Scan | null }) {
  const prompt = fixPrompt(f, scan);
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(prompt);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <p className="text-sm text-muted">Paste this into Claude Code or Cursor to fix the issue locally.</p>
        <Button variant="fix" size="sm" onClick={copy}>
          {copied ? <Check className="size-4" /> : <Copy className="size-4" />}
          {copied ? "Copied" : "Copy Prompt for Claude / Cursor"}
        </Button>
      </div>
      <pre className="max-h-[60vh] overflow-auto whitespace-pre-wrap rounded-xl border border-line bg-surface p-4 font-mono text-[12px] leading-relaxed">
        {prompt}
      </pre>
    </div>
  );
}
