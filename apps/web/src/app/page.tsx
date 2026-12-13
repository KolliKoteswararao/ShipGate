import { Activity, GitPullRequest, KeyRound, Radar, ShieldCheck, Users } from "lucide-react";
import { HeroScanBar } from "@/components/HeroScanBar";
import { PreviewCarousel } from "@/components/PreviewCarousel";
import { PricingCards } from "@/components/PricingCards";
import { CHECKS } from "@/lib/checks";

const PILLARS = [
  {
    icon: Users,
    title: "Live 2-user BOLA simulation",
    body: "Two isolated browser sessions try to read each other's data, plus anonymous replays against your Supabase or Firebase tables.",
  },
  {
    icon: KeyRound,
    title: "Secrets, now and in history",
    body: "gitleaks across every commit and branch, plus your shipped client bundle for keys that should never leave the server.",
  },
  {
    icon: Radar,
    title: "Safe live probes",
    body: "Hostile-origin CORS preflights, a 15-request burst for rate limits, exposed .env and .git, stack traces and source maps.",
  },
  {
    icon: GitPullRequest,
    title: "From finding to fix",
    body: "Each finding comes with the attacker's view, the fix, and a ready prompt for Claude Code or Cursor. Re-verify in seconds.",
  },
];

export default function Home() {
  return (
    <main>
      <section id="scan" className="relative overflow-hidden">
        <div className="pointer-events-none absolute inset-x-0 -top-40 h-[480px] bg-[radial-gradient(ellipse_at_center,rgb(99_102_241/0.18),transparent_65%)]" aria-hidden />
        <div className="relative mx-auto max-w-3xl px-4 pb-16 pt-20 text-center sm:px-6 sm:pt-28">
          <p className="animate-fade-up mb-5 inline-flex items-center gap-2 rounded-full border border-line bg-surface px-3 py-1 font-mono text-xs text-muted">
            <span className="relative flex size-2">
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-pass opacity-60" />
              <span className="relative inline-flex size-2 rounded-full bg-pass" />
            </span>
            19-point pre-flight audit for AI-built apps
          </p>
          <h1 className="animate-fade-up stagger-1 text-balance text-4xl font-semibold tracking-tight sm:text-6xl">
            Ship AI-built apps without leaking your database on Day&nbsp;1.
          </h1>
          <p className="animate-fade-up stagger-2 mx-auto mt-5 max-w-xl text-pretty text-base text-muted sm:text-lg">
            Paste a live URL or a public GitHub repo. ShipGate runs 19 security checks in isolated sandboxes and shows you
            exactly what an attacker would see, in about a minute.
          </p>
          <div className="animate-fade-up stagger-3 mt-10">
            <HeroScanBar />
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-7xl px-4 pb-20 sm:px-6">
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
          {CHECKS.slice(0, 18).map((c) => (
            <div key={c.key} className="flex items-center gap-2 rounded-xl border border-line bg-surface px-3 py-2.5 text-xs text-muted">
              <span className="font-mono text-faint">{String(c.number).padStart(2, "0")}</span>
              <span className="truncate">{c.name}</span>
            </div>
          ))}
          <div className="flex items-center gap-2 rounded-xl border border-pass/30 bg-pass/10 px-3 py-2.5 text-xs text-pass">
            <ShieldCheck className="size-3.5" />
            <span className="truncate">Ship-Readiness Score</span>
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-7xl px-4 pb-24 sm:px-6">
        <div className="mb-8 max-w-2xl">
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">See the exploit. Ship the fix.</h2>
          <p className="mt-2 text-muted">Examples of the launch blockers ShipGate flags in AI-generated code, and the shape of the fix.</p>
        </div>
        <PreviewCarousel />
      </section>

      <section className="mx-auto max-w-7xl px-4 pb-24 sm:px-6">
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {PILLARS.map(({ icon: Icon, title, body }) => (
            <div key={title} className="rounded-2xl border border-line bg-surface p-5">
              <Icon className="size-5 text-fix" />
              <h3 className="mt-4 font-semibold">{title}</h3>
              <p className="mt-2 text-sm text-muted">{body}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="pricing" className="mx-auto max-w-7xl scroll-mt-20 px-4 pb-28 sm:px-6">
        <div className="mb-8 text-center">
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">Simple pricing, in your currency</h2>
          <p className="mt-2 text-muted">Start free. Pay when you are ready to launch.</p>
        </div>
        <PricingCards />
      </section>

      <footer className="border-t border-line">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-8 text-xs text-faint sm:px-6">
          <span className="flex items-center gap-2">
            <Activity className="size-3.5" /> ShipGate audits itself with the same 19 checks.
          </span>
          <span>© {new Date().getFullYear()} ShipGate</span>
        </div>
      </footer>
    </main>
  );
}
