"use client";

import { useRouter } from "next/navigation";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { HistoryPoint } from "@/lib/types";

interface Point {
  scanId: string;
  label: string;
  score: number;
  grade: string;
  commit: string;
  blocked: boolean;
}

/** Ship-Readiness Score across recent scans (oldest left). Client-only. */
export default function ScoreTimeline({ history }: { history: HistoryPoint[] }) {
  const router = useRouter();
  const data: Point[] = [...history]
    .reverse()
    .filter((h) => h.score !== null)
    .map((h) => ({
      scanId: h.scan_id,
      label: h.completed_at ? new Date(h.completed_at).toLocaleDateString(undefined, { month: "short", day: "numeric" }) : "",
      score: h.score ?? 0,
      grade: h.grade ?? "",
      commit: h.commit_sha?.slice(0, 7) ?? "",
      blocked: h.launch_blocked,
    }));

  if (data.length === 0) {
    return <div className="grid h-56 place-items-center text-sm text-muted">Run your first scan to start the timeline.</div>;
  }

  return (
    <div className="h-56 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart
          data={data}
          margin={{ top: 8, right: 8, bottom: 0, left: -24 }}
          onClick={(s) => {
            const idx = typeof s?.activeTooltipIndex === "number" ? s.activeTooltipIndex : Number(s?.activeTooltipIndex);
            const p = Number.isFinite(idx) ? data[idx] : undefined;
            if (p) router.push(`/scan/${p.scanId}`);
          }}
        >
          <defs>
            <linearGradient id="sg-score" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10b981" stopOpacity={0.35} />
              <stop offset="100%" stopColor="#10b981" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="var(--sg-line)" strokeDasharray="3 3" vertical={false} />
          <XAxis dataKey="label" tick={{ fill: "var(--sg-faint)", fontSize: 11 }} tickLine={false} axisLine={false} />
          <YAxis domain={[0, 100]} ticks={[0, 40, 60, 75, 88, 100]} tick={{ fill: "var(--sg-faint)", fontSize: 11 }} tickLine={false} axisLine={false} />
          <Tooltip
            cursor={{ stroke: "var(--sg-line)" }}
            content={({ active, payload }) => {
              const p = active ? (payload?.[0]?.payload as Point | undefined) : undefined;
              if (!p) return null;
              return (
                <div className="rounded-lg border border-line bg-surface px-3 py-2 text-xs shadow-xl">
                  <div className="font-mono text-sm font-semibold">
                    {p.score} <span className={p.blocked ? "text-crit" : "text-pass"}>{p.grade}</span>
                  </div>
                  <div className="text-muted">{p.label}{p.commit ? ` · ${p.commit}` : ""}</div>
                  {p.blocked && <div className="text-crit">launch blocked</div>}
                </div>
              );
            }}
          />
          <Area type="monotone" dataKey="score" stroke="#10b981" strokeWidth={2} fill="url(#sg-score)" activeDot={{ r: 4, cursor: "pointer" }} isAnimationActive />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
