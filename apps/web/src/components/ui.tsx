import type { ButtonHTMLAttributes, ReactNode } from "react";
import { gradeTone } from "@/lib/checks";
import type { Severity } from "@/lib/types";

export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

type Variant = "primary" | "fix" | "ghost" | "outline" | "danger";

const VARIANTS: Record<Variant, string> = {
  primary: "bg-fg text-bg hover:opacity-90",
  fix: "bg-fix text-white hover:bg-indigo-500 shadow-[0_0_0_1px_rgb(99_102_241/0.4),0_8px_24px_-8px_rgb(99_102_241/0.6)]",
  ghost: "text-muted hover:text-fg hover:bg-hover",
  outline: "border border-line text-fg hover:bg-hover",
  danger: "bg-crit text-white hover:bg-red-500",
};

export function buttonClass(variant: Variant = "outline", size: "sm" | "md" | "lg" = "md"): string {
  const sizes = { sm: "h-8 px-3 text-xs", md: "h-10 px-4 text-sm", lg: "h-12 px-6 text-base" };
  return cn(
    "inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-[background,opacity,transform,color] duration-150 active:scale-[0.98] disabled:pointer-events-none disabled:opacity-45 select-none whitespace-nowrap",
    sizes[size],
    VARIANTS[variant],
  );
}

export function Button({
  variant = "outline",
  size = "md",
  className,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md" | "lg" }) {
  return <button type="button" className={cn(buttonClass(variant, size), className)} {...rest} />;
}

export function Card({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn("rounded-2xl border border-line bg-surface", className)}>{children}</div>;
}

const SEV: Record<Severity, string> = {
  critical: "bg-crit/15 text-crit ring-crit/30",
  high: "bg-orange-500/15 text-orange-400 ring-orange-500/30 light:text-orange-600",
  medium: "bg-warn/15 text-warn ring-warn/30 light:text-amber-600",
  low: "bg-sky-500/15 text-sky-400 ring-sky-500/30 light:text-sky-600",
  info: "bg-zinc-500/15 text-muted ring-zinc-500/30",
};

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ring-1 ring-inset",
        SEV[severity],
        className,
      )}
    >
      {severity}
    </span>
  );
}

export function GradeBadge({
  grade,
  blocked,
  className,
}: {
  grade: string | null;
  blocked: boolean;
  className?: string;
}) {
  const tone = gradeTone(grade, blocked);
  const cls = {
    pass: "bg-pass/15 text-pass ring-pass/30",
    warn: "bg-warn/15 text-warn ring-warn/30",
    crit: "bg-crit/15 text-crit ring-crit/30",
    idle: "bg-zinc-500/10 text-faint ring-line",
  }[tone];
  return (
    <span
      className={cn(
        "inline-flex min-w-9 items-center justify-center rounded-md px-1.5 py-0.5 font-mono text-xs font-bold ring-1 ring-inset",
        cls,
        className,
      )}
    >
      {grade ?? "—"}
    </span>
  );
}

export function Spinner({ className }: { className?: string }) {
  return (
    <svg className={cn("size-4 animate-spin", className)} viewBox="0 0 24 24" fill="none" aria-hidden>
      <circle cx="12" cy="12" r="10" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
      <path d="M22 12a10 10 0 0 0-10-10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="rounded border border-line bg-hover px-1.5 py-0.5 font-mono text-[10px] text-muted">{children}</kbd>
  );
}

export function timeAgo(iso: string | null): string {
  if (!iso) return "";
  const secs = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (secs < 60) return "just now";
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86_400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86_400)}d ago`;
}

/** GitHub mark (lucide no longer ships brand icons). */
export function GithubIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" className={cn("size-4", className)} aria-hidden>
      <path d="M12 .5C5.65.5.5 5.65.5 12a11.5 11.5 0 0 0 7.86 10.92c.58.1.79-.25.79-.56v-2c-3.2.7-3.87-1.37-3.87-1.37-.53-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.77 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.38-5.25 5.67.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.56A11.5 11.5 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z" />
    </svg>
  );
}
