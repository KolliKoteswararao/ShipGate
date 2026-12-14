"use client";

import { Check, CreditCard, ShieldCheck } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useId, useState, type ReactNode } from "react";
import { Button, cn, Spinner } from "@/components/ui";
import { api, describeError } from "@/lib/api";
import {
  detectCurrency,
  isSku,
  KIND_LABEL,
  PAID_PLANS,
  providerFor,
  type BillingStatus,
  type Currency,
  type Sku,
} from "@/lib/billing";
import { useSession } from "@/lib/session";
import type { ProjectSummary } from "@/lib/types";

const TIER_LABEL: Record<BillingStatus["tier"], string> = { free: "Free", solo: "Solo", agency: "Agency" };

function Notice({ tone, children }: { tone: "pass" | "warn"; children: ReactNode }) {
  return (
    <div
      role="status"
      className={cn(
        "mb-6 rounded-xl border p-3 text-sm",
        tone === "pass" ? "border-pass/40 bg-pass/5 text-pass" : "border-warn/40 bg-warn/5 text-warn",
      )}
    >
      {children}
    </div>
  );
}

function formatDate(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function BillingView() {
  const { me, loading, org } = useSession();
  const router = useRouter();
  const search = useSearchParams();
  const checkoutResult = search.get("checkout");
  const wanted = search.get("plan");
  const [status, setStatus] = useState<BillingStatus | null>(null);
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [projectId, setProjectId] = useState("");
  const [currency, setCurrency] = useState<Currency>("USD");
  const [busy, setBusy] = useState<Sku | null>(null);
  const [selected, setSelected] = useState<Sku>(isSku(wanted) ? wanted : "audit_pass");
  const [error, setError] = useState<string | null>(null);
  const [waiting, setWaiting] = useState(checkoutResult === "success");
  const projectField = useId();

  useEffect(() => setCurrency(detectCurrency()), []);

  useEffect(() => {
    if (!loading && !me) router.replace(`/auth/signin?next=${encodeURIComponent(`/billing${wanted ? `?plan=${wanted}` : ""}`)}`);
  }, [loading, me, router, wanted]);

  const load = useCallback(async () => {
    if (!org) return null;
    try {
      const [s, p] = await Promise.all([
        api<BillingStatus>(`/api/v1/orgs/${org.id}/billing`),
        api<{ projects: ProjectSummary[] }>(`/api/v1/orgs/${org.id}/projects`),
      ]);
      setStatus(s);
      setProjects(p.projects);
      setProjectId((cur) => cur || p.projects[0]?.id || "");
      setError(null);
      return s;
    } catch (e) {
      setError(describeError(e));
      return null;
    }
  }, [org]);

  useEffect(() => {
    void load();
  }, [load]);

  // After a successful checkout the provider's webhook usually lands within
  // seconds. Re-read a few times so the unlock shows without a manual reload.
  useEffect(() => {
    if (!waiting) return;
    let tries = 0;
    const timer = setInterval(async () => {
      tries += 1;
      const s = await load();
      const fresh = s?.entitlements.some((e) => e.active && Date.now() - Date.parse(e.created_at) < 15 * 60_000) ?? false;
      if (fresh || tries >= 10) {
        setWaiting(false);
        clearInterval(timer);
      }
    }, 3000);
    return () => clearInterval(timer);
  }, [waiting, load]);

  const buy = async (sku: Sku) => {
    if (!org) return;
    setBusy(sku);
    setError(null);
    try {
      const body: Record<string, string> = { org_id: org.id, provider: providerFor(currency), sku };
      if (sku === "audit_pass") {
        if (!projectId) {
          setError("Create a project first: the Audit Pass unlocks one project.");
          return;
        }
        body.project_id = projectId;
      }
      const r = await api<{ url: string }>("/api/v1/billing/checkout", { method: "POST", body });
      if (!/^https:\/\//.test(r.url)) throw new Error("bad checkout url");
      window.location.assign(r.url);
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy(null);
    }
  };

  if (!me || !org) {
    return (
      <main className="mx-auto max-w-5xl px-4 py-10 text-sm text-muted">
        <span className="flex items-center gap-3">
          <Spinner className="text-fix" /> Loading billing…
        </span>
      </main>
    );
  }

  const canBuy = status?.role === "owner" || status?.role === "admin";
  const provider = providerFor(currency);
  const providerReady = status ? status.providers[provider] : false;
  const projectName = (id: string | null) => projects.find((p) => p.id === id)?.name ?? "a deleted project";
  const active = status?.entitlements.filter((e) => e.active && new Date(e.valid_until) > new Date()) ?? [];
  const passes = active.filter((e) => e.kind === "audit_pass");
  // An Audit Pass is per project, so the workspace tier stays "free"; name
  // what was bought instead of showing "Free" to someone who just paid.
  const planLabel = !status
    ? "…"
    : status.tier !== "free"
      ? TIER_LABEL[status.tier]
      : passes.length > 0
        ? `Audit Pass (${passes.length} project${passes.length === 1 ? "" : "s"})`
        : "Free";
  const paid = planLabel !== "Free" && planLabel !== "…";
  const ownsPlan = (sku: Sku) =>
    sku === "audit_pass"
      ? passes.some((e) => e.project_id === projectId)
      : active.some((e) => e.kind === (sku === "solo_monthly" ? "solo_sub" : "agency_sub"));

  return (
    <main className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
      <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Billing</h1>
          <p className="mt-1 text-sm text-muted">
            Unlock private repository scans, AI fixes, fix pull requests and the CI Ship-Gate.
          </p>
        </div>
        <div role="radiogroup" aria-label="Currency" className="inline-flex rounded-xl border border-line bg-surface p-1 text-sm">
          {(["USD", "INR"] as const).map((c) => (
            <button
              key={c}
              type="button"
              role="radio"
              aria-checked={currency === c}
              onClick={() => setCurrency(c)}
              className={cn("rounded-lg px-4 py-1.5 font-mono transition-colors", currency === c ? "bg-hover text-fg" : "text-muted hover:text-fg")}
            >
              {c === "USD" ? "$ USD" : "₹ INR"}
            </button>
          ))}
        </div>
      </div>

      {checkoutResult === "success" && (
        <Notice tone="pass">
          {waiting ? (
            <span className="flex items-center gap-2">
              <Spinner /> Payment received. Waiting for the payment provider to confirm it (usually a few seconds)…
            </span>
          ) : (
            "Payment confirmed. Your plan is active below. If it is not listed yet, refresh this page in a minute."
          )}
        </Notice>
      )}
      {checkoutResult === "cancelled" && <Notice tone="warn">Checkout was cancelled. Nothing was charged.</Notice>}
      {error && (
        <p className="mb-6 text-sm text-crit" role="alert">
          {error}
        </p>
      )}

      <section className="mb-8 rounded-2xl border border-line bg-surface p-5">
        <div className="flex flex-wrap items-center gap-3">
          <ShieldCheck className="size-5 text-fix" />
          <h2 className="font-semibold">Current plan</h2>
          <span
            className={cn(
              "rounded-full px-2.5 py-0.5 text-xs font-medium",
              paid ? "bg-pass/15 text-pass ring-1 ring-inset ring-pass/30" : "bg-hover",
            )}
          >
            {planLabel}
          </span>
        </div>
        {active.length === 0 ? (
          <p className="mt-3 text-sm text-muted">No paid plan yet. Public scans and copy-paste fix prompts stay free.</p>
        ) : (
          <ul className="mt-3 divide-y divide-line text-sm">
            {active.map((e) => (
              <li key={e.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2.5">
                <span className="font-medium">{KIND_LABEL[e.kind]}</span>
                {e.kind === "audit_pass" && <span className="text-muted">for {projectName(e.project_id)}</span>}
                <span className="font-mono text-xs text-faint">{e.provider}</span>
                <span className="ml-auto text-xs text-muted">
                  {e.kind === "audit_pass" ? "until" : "renews by"} {formatDate(e.valid_until)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {!canBuy && status && (
        <Notice tone="warn">Only workspace owners and admins can buy a plan. Ask one of them to open this page.</Notice>
      )}
      {status && !providerReady && (
        <Notice tone="warn">
          {currency === "INR" ? "Razorpay (INR)" : "Stripe (USD)"} is not configured on this ShipGate server.
          {status.providers[provider === "stripe" ? "razorpay" : "stripe"] ? ` Switch to ${currency === "INR" ? "USD" : "INR"} above.` : ""}
        </Notice>
      )}

      <div role="radiogroup" aria-label="Plan" className="grid gap-4 md:grid-cols-3">
        {PAID_PLANS.map((p) => (
          <div
            key={p.sku}
            role="radio"
            aria-checked={selected === p.sku}
            tabIndex={0}
            onClick={() => setSelected(p.sku)}
            onKeyDown={(e) => {
              if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) {
                e.preventDefault();
                setSelected(p.sku);
              }
            }}
            className={cn(
              "relative flex cursor-pointer flex-col rounded-2xl border bg-surface p-6 outline-none transition-colors focus-visible:ring-2 focus-visible:ring-fix/60",
              selected === p.sku ? "border-fix ring-1 ring-fix/40" : "border-line hover:border-fix/40",
            )}
          >
            {p.featured && (
              <span className="absolute -top-2.5 left-6 rounded-full bg-fix px-2.5 py-0.5 text-[11px] font-semibold text-white">
                Most popular for launches
              </span>
            )}
            <div className="flex items-center gap-2">
              <h3 className="font-semibold">{p.name}</h3>
              {ownsPlan(p.sku) && (
                <span className="ml-auto rounded-full bg-pass/15 px-2 py-0.5 text-[11px] font-medium text-pass ring-1 ring-inset ring-pass/30">
                  Active
                </span>
              )}
            </div>
            <p className="mt-1 text-sm text-muted">{p.blurb}</p>
            <div className="mt-5 flex items-baseline gap-1">
              <span className="font-mono text-4xl font-semibold tracking-tight">{currency === "USD" ? p.usd : p.inr}</span>
              <span className="text-sm text-faint">{p.cadence}</span>
            </div>
            <ul className="mt-6 flex-1 space-y-2.5 text-sm">
              {p.features.map((f) => (
                <li key={f} className="flex gap-2 text-muted">
                  <Check className="mt-0.5 size-4 shrink-0 text-pass" />
                  {f}
                </li>
              ))}
            </ul>
            {p.sku === "audit_pass" && (
              <div className="mt-5">
                <label htmlFor={projectField} className="mb-1.5 block text-xs font-medium text-muted">
                  Project to unlock
                </label>
                {projects.length === 0 ? (
                  <p className="text-xs text-faint">Create a project on the Dashboard first.</p>
                ) : (
                  <select
                    id={projectField}
                    value={projectId}
                    onChange={(e) => setProjectId(e.target.value)}
                    className="h-10 w-full rounded-lg border border-line bg-bg px-2 text-sm"
                  >
                    {projects.map((pr) => (
                      <option key={pr.id} value={pr.id}>
                        {pr.name}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            )}
            <Button
              variant={selected === p.sku ? "fix" : "outline"}
              className="mt-5 w-full"
              disabled={!canBuy || !providerReady || busy !== null || (p.sku === "audit_pass" && !projectId)}
              onClick={() => {
                setSelected(p.sku);
                void buy(p.sku);
              }}
            >
              {busy === p.sku ? <Spinner /> : <CreditCard className="size-4" />} Buy {p.name}
            </Button>
          </div>
        ))}
      </div>
      <p className="mt-6 text-center text-xs text-faint">
        {currency === "INR"
          ? "Prices in Indian rupees, payable by UPI or card through Razorpay."
          : "Prices in US dollars, payable by card through Stripe."}{" "}
        You are sent to the provider&apos;s own checkout page. Taxes may apply.
      </p>
    </main>
  );
}

export default function BillingPage() {
  return (
    <Suspense>
      <BillingView />
    </Suspense>
  );
}
