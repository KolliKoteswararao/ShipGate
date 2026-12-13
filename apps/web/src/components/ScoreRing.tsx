"use client";

import { motion, useMotionValueEvent, useSpring } from "framer-motion";
import { useEffect, useState } from "react";
import { gradeTone } from "@/lib/checks";
import { cn } from "./ui";

const R = 52;
const C = 2 * Math.PI * R;

const STROKE = { pass: "stroke-pass", warn: "stroke-warn", crit: "stroke-crit", idle: "stroke-fix" } as const;
const TEXT = { pass: "text-pass", warn: "text-warn", crit: "text-crit", idle: "text-fix" } as const;

/** Animated 0-100 gauge. The number springs to each new value. */
export function ScoreRing({
  score,
  grade,
  blocked,
  scanning,
}: {
  score: number | null;
  grade: string | null;
  blocked: boolean;
  scanning: boolean;
}) {
  const target = score ?? 0;
  const spring = useSpring(0, { stiffness: 70, damping: 18, mass: 0.9 });
  const [shown, setShown] = useState(0);
  useMotionValueEvent(spring, "change", (v) => setShown(Math.round(v)));
  useEffect(() => {
    spring.set(target);
  }, [spring, target]);

  const tone = scanning && !grade ? "idle" : gradeTone(grade, blocked);

  return (
    <div className="relative size-40 shrink-0">
      <svg viewBox="0 0 120 120" className="size-full -rotate-90" aria-hidden>
        <circle cx="60" cy="60" r={R} fill="none" className="stroke-line" strokeWidth="8" />
        <motion.circle
          cx="60"
          cy="60"
          r={R}
          fill="none"
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={C}
          initial={false}
          animate={{ strokeDashoffset: C * (1 - Math.min(100, Math.max(0, shown)) / 100) }}
          transition={{ duration: 0.12, ease: "linear" }}
          className={cn(STROKE[tone], "transition-[stroke] duration-500")}
        />
      </svg>
      {scanning && (
        <span className="absolute inset-3 animate-spin rounded-full border-2 border-transparent border-t-fix/50 [animation-duration:2.4s]" aria-hidden />
      )}
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-4xl font-semibold tabular-nums" aria-live="polite" aria-label={`Score ${target} out of 100`}>
          {score === null ? "--" : shown}
        </span>
        <span className={cn("mt-0.5 font-mono text-sm font-bold", TEXT[tone])}>{grade ?? (scanning ? "scanning" : "")}</span>
      </div>
    </div>
  );
}
