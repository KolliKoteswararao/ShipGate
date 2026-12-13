"use client";

import { AnimatePresence, motion } from "framer-motion";
import { AlertTriangle, Check, CircleSlash, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { CHECKS } from "@/lib/checks";
import type { CheckStatus, Severity } from "@/lib/types";
import { cn, SeverityBadge } from "./ui";

export type TilePhase = "idle" | "running" | "done";

export interface TileState {
  phase: TilePhase;
  status?: CheckStatus;
  severity?: Severity;
  count?: number;
}

type Filter = "all" | "blockers" | "warnings" | "passed";

function matches(t: TileState | undefined, f: Filter): boolean {
  if (f === "all") return true;
  if (!t || t.phase !== "done") return false;
  if (f === "blockers") return t.status === "fail";
  if (f === "warnings") return t.status === "warn";
  return t.status === "pass";
}

export function BentoSecurityMatrix({
  tiles,
  onSelect,
}: {
  tiles: Record<string, TileState>;
  onSelect: (checkKey: string) => void;
}) {
  const [filter, setFilter] = useState<Filter>("all");
  const counts = useMemo(() => {
    const vals = CHECKS.map((c) => tiles[c.key]);
    return {
      all: CHECKS.length,
      blockers: vals.filter((t) => matches(t, "blockers")).length,
      warnings: vals.filter((t) => matches(t, "warnings")).length,
      passed: vals.filter((t) => matches(t, "passed")).length,
    };
  }, [tiles]);

  const pills: Array<[Filter, string]> = [
    ["all", `All (${counts.all})`],
    ["blockers", `Blockers (${counts.blockers})`],
    ["warnings", `Warnings (${counts.warnings})`],
    ["passed", `Passed (${counts.passed})`],
  ];

  return (
    <div>
      <div className="mb-4 flex flex-wrap gap-2" role="tablist" aria-label="Filter checks">
        {pills.map(([f, label]) => (
          <button
            key={f}
            type="button"
            role="tab"
            aria-selected={filter === f}
            onClick={() => setFilter(f)}
            className={cn(
              "rounded-full border px-3 py-1 text-xs transition-colors",
              filter === f ? "border-fg/30 bg-hover text-fg" : "border-line text-muted hover:text-fg",
              f === "blockers" && counts.blockers > 0 && filter !== f && "text-crit",
            )}
          >
            {label}
          </button>
        ))}
      </div>
      <motion.div layout className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
        <AnimatePresence initial={false}>
          {CHECKS.filter((c) => matches(tiles[c.key], filter)).map((c) => (
            <Tile key={c.key} n={c.number} name={c.name} blurb={c.blurb} t={tiles[c.key]} onClick={() => onSelect(c.key)} />
          ))}
        </AnimatePresence>
      </motion.div>
    </div>
  );
}

function Tile({
  n,
  name,
  blurb,
  t,
  onClick,
}: {
  n: number;
  name: string;
  blurb: string;
  t: TileState | undefined;
  onClick: () => void;
}) {
  const phase = t?.phase ?? "idle";
  const done = phase === "done";
  const status = t?.status;
  const fail = done && status === "fail";
  const warn = done && status === "warn";
  const pass = done && status === "pass";
  const skipped = done && status === "skipped";
  const critical = fail && t?.severity === "critical";

  return (
    <motion.button
      layout
      type="button"
      onClick={onClick}
      initial={{ opacity: 0, scale: 0.96 }}
      animate={{ opacity: 1, scale: 1 }}
      exit={{ opacity: 0, scale: 0.96 }}
      whileHover={{ y: -3 }}
      transition={{ type: "spring", stiffness: 380, damping: 30 }}
      className={cn(
        "group relative flex min-h-28 flex-col overflow-hidden rounded-2xl border bg-surface p-4 text-left transition-colors hover:bg-hover",
        fail ? "border-crit/40" : warn ? "border-warn/40" : pass ? "border-pass/30" : "border-line",
        critical && "animate-pulse-crit",
        n === 19 && "sm:col-span-2 lg:col-span-1 xl:col-span-1",
      )}
      aria-label={`Check ${n}: ${name}. ${done ? status : phase === "running" ? "running" : "queued"}`}
    >
      <div className="flex items-start justify-between gap-3">
        <span className="font-mono text-[11px] text-faint">{String(n).padStart(2, "0")}</span>
        <StatusIcon phase={phase} status={status} />
      </div>
      <div className="mt-2 font-medium leading-snug">{name}</div>
      <div className="mt-1 line-clamp-2 text-xs text-muted">{blurb}</div>
      <div className="mt-auto flex items-center gap-2 pt-3 text-xs">
        {phase === "idle" && <span className="font-mono text-faint">queued</span>}
        {phase === "running" && <span className="font-mono text-fix">scanning…</span>}
        {pass && <span className="font-mono font-semibold text-pass">PASS</span>}
        {skipped && <span className="font-mono text-faint">SKIPPED</span>}
        {(fail || warn) && t?.severity && (
          <>
            <span className={cn("font-mono font-semibold", fail ? "text-crit" : "text-warn")}>{fail ? "FAIL" : "WARN"}</span>
            <SeverityBadge severity={t.severity} />
            {t.count ? <span className="text-faint">{t.count} {t.count === 1 ? "finding" : "findings"}</span> : null}
          </>
        )}
      </div>
      {phase === "running" && <span className="absolute inset-x-0 bottom-0 h-0.5 animate-pulse bg-fix" aria-hidden />}
    </motion.button>
  );
}

function StatusIcon({ phase, status }: { phase: TilePhase; status?: CheckStatus }) {
  if (phase === "running") {
    return (
      <span className="relative grid size-6 place-items-center" aria-hidden>
        <span className="absolute size-3 animate-radar rounded-full bg-fix/60" />
        <span className="size-2 rounded-full bg-fix" />
      </span>
    );
  }
  if (phase === "idle") return <span className="size-2 rounded-full bg-line" aria-hidden />;
  if (status === "pass") {
    return (
      <motion.span initial={{ scale: 0.4 }} animate={{ scale: 1 }} className="grid size-6 place-items-center rounded-full bg-pass/15 text-pass">
        <Check className="size-3.5" />
      </motion.span>
    );
  }
  if (status === "fail") {
    return (
      <motion.span initial={{ scale: 0.4 }} animate={{ scale: 1 }} className="grid size-6 place-items-center rounded-full bg-crit/15 text-crit">
        <ShieldAlert className="size-3.5" />
      </motion.span>
    );
  }
  if (status === "warn") {
    return (
      <span className="grid size-6 place-items-center rounded-full bg-warn/15 text-warn">
        <AlertTriangle className="size-3.5" />
      </span>
    );
  }
  return (
    <span className="grid size-6 place-items-center rounded-full bg-zinc-500/10 text-faint">
      <CircleSlash className="size-3.5" />
    </span>
  );
}
