"use client";

import { cn } from "./ui";

/** A short, subtle particle shimmer (CSS only; respects reduced motion). */
export function Celebration({ show }: { show: boolean }) {
  if (!show) return null;
  const colors = ["bg-pass", "bg-fix", "bg-emerald-300", "bg-pass", "bg-indigo-300", "bg-pass", "bg-fix", "bg-emerald-300", "bg-pass"];
  const spots = ["spark-1", "spark-2", "spark-3", "spark-4", "spark-5", "spark-6", "spark-7", "spark-8", "spark-9"];
  return (
    <div className="pointer-events-none absolute inset-x-0 bottom-0 h-40 overflow-hidden" aria-hidden>
      {colors.map((c, i) => (
        <span key={i} className={cn("absolute bottom-4 size-1.5 animate-shimmer rounded-full", c, spots[i])} />
      ))}
    </div>
  );
}
