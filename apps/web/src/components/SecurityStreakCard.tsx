import { Flame, ShieldX } from "lucide-react";
import type { Streak } from "@/lib/types";

export function SecurityStreakCard({ streak }: { streak: Streak | null }) {
  const days = streak?.days_without_secret_leak ?? null;
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <div className="rounded-2xl border border-line bg-surface p-5">
        <div className="flex items-center gap-2 text-sm text-muted">
          <Flame className="size-4 text-warn" /> Days without a secret leak
        </div>
        <div className="mt-3 font-mono text-4xl font-semibold tabular-nums">{days ?? "—"}</div>
        <p className="mt-1 text-xs text-faint">
          {days === null ? "Starts with your first completed scan." : "Since the last exposed key or history secret."}
        </p>
      </div>
      <div className="rounded-2xl border border-line bg-surface p-5">
        <div className="flex items-center gap-2 text-sm text-muted">
          <ShieldX className="size-4 text-crit" /> Critical bugs blocked before prod
        </div>
        <div className="mt-3 font-mono text-4xl font-semibold tabular-nums">{streak?.critical_blocked ?? 0}</div>
        <p className="mt-1 text-xs text-faint">Distinct launch blockers ShipGate caught across your scans.</p>
      </div>
    </div>
  );
}
