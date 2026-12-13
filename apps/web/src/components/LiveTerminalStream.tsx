"use client";

import { ChevronDown, Terminal } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { StreamState } from "@/lib/sse";
import { cn } from "./ui";

export interface LogLine {
  id: number;
  ts: string;
  source: string;
  text: string;
  tone: "info" | "pass" | "fail" | "warn" | "system";
}

const TONE: Record<LogLine["tone"], string> = {
  info: "text-zinc-300",
  pass: "text-emerald-400",
  fail: "text-red-400",
  warn: "text-amber-400",
  system: "text-indigo-300",
};

const STATE_LABEL: Record<StreamState, string> = {
  connecting: "connecting",
  open: "live",
  reconnecting: "reconnecting",
  closed: "complete",
  error: "disconnected",
};

/** Collapsible real-time scanner telemetry. Always dark, like a terminal. */
export function LiveTerminalStream({ lines, state }: { lines: LogLine[]; state: StreamState }) {
  const [open, setOpen] = useState(true);
  const box = useRef<HTMLDivElement>(null);
  const stick = useRef(true);

  useEffect(() => {
    const el = box.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [lines, open]);

  const onScroll = () => {
    const el = box.current;
    if (el) stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
  };

  return (
    <div className="overflow-hidden rounded-2xl border border-line bg-term">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-2 border-b border-white/5 px-4 py-2.5 text-left text-xs text-zinc-400 hover:text-zinc-200"
        aria-expanded={open}
      >
        <Terminal className="size-3.5" />
        <span className="font-mono">scanner telemetry</span>
        <span className="ml-2 flex items-center gap-1.5 font-mono">
          <span
            className={cn(
              "size-1.5 rounded-full",
              state === "open" ? "animate-pulse bg-emerald-400" : state === "closed" ? "bg-zinc-500" : state === "error" ? "bg-red-400" : "bg-amber-400",
            )}
          />
          {STATE_LABEL[state]}
        </span>
        <span className="ml-auto font-mono text-zinc-500">{lines.length} lines</span>
        <ChevronDown className={cn("size-4 transition-transform", open ? "rotate-180" : "")} />
      </button>
      {open && (
        <div
          ref={box}
          onScroll={onScroll}
          className="h-72 overflow-y-auto px-4 py-3 font-mono text-[12px] leading-relaxed"
          role="log"
          aria-live="off"
          aria-label="Scanner telemetry"
        >
          {lines.length === 0 && <div className="text-zinc-500">waiting for the first sandbox to report…</div>}
          {lines.map((l) => (
            <div key={l.id} className="flex gap-3">
              <span className="shrink-0 text-zinc-600">{l.ts.slice(11, 19) || "--:--:--"}</span>
              <span className="hidden w-32 shrink-0 truncate text-zinc-500 sm:block">{l.source}</span>
              <span className={cn("min-w-0 whitespace-pre-wrap break-words", TONE[l.tone])}>{l.text}</span>
            </div>
          ))}
          {state === "open" && <span className="inline-block h-3.5 w-2 animate-blink bg-zinc-400 align-middle" aria-hidden />}
        </div>
      )}
    </div>
  );
}
