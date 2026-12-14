"use client";

import { Check } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { detectCurrency, type Currency } from "@/lib/billing";
import { buttonClass, cn } from "./ui";


interface Plan {
  id: string;
  name: string;
  usd: string;
  inr: string;
  cadence: string;
  blurb: string;
  features: string[];
  cta: string;
  href: string;
  featured?: boolean;
}

const PLANS: Plan[] = [
  {
    id: "free",
    name: "Instant Scan",
    usd: "$0",
    inr: "₹0",
    cadence: "",
    blurb: "Public URL or public repo. No sign-up.",
    features: ["All 19 checks on public targets", "Live Mission Control stream", "Copy-paste fix prompts"],
    cta: "Run a free scan",
    href: "/#scan",
  },
  {
    id: "audit_pass",
    name: "Audit Pass",
    usd: "$39",
    inr: "₹2,999",
    cadence: "one-time",
    blurb: "One project, ready for launch day.",
    features: ["Private repo audit", "1-click Auto-Fix PRs", "Signed PDF certificate", "Verified badge"],
    cta: "Get the Audit Pass",
    href: "/billing?plan=audit_pass",
    featured: true,
  },
  {
    id: "solo",
    name: "Solo",
    usd: "$19",
    inr: "₹1,499",
    cadence: "/mo",
    blurb: "Continuous protection for indie builders.",
    features: ["Unlimited private scans", "Auto-Fix PRs", "CI Ship-Gate on pull requests", "Security streak & timeline"],
    cta: "Start Solo",
    href: "/billing?plan=solo_monthly",
  },
  {
    id: "agency",
    name: "Agency",
    usd: "$79",
    inr: "₹6,499",
    cadence: "/mo",
    blurb: "Ship client apps with your brand on the certificate.",
    features: ["Everything in Solo", "White-label PDF certificates", "Multiple client projects", "Team members"],
    cta: "Start Agency",
    href: "/billing?plan=agency_monthly",
  },
];

export function PricingCards() {
  const [currency, setCurrency] = useState<Currency>("USD");
  // The whole card is selectable; the launch pass starts selected.
  const [selected, setSelected] = useState<string>(PLANS.find((p) => p.featured)?.id ?? "free");

  useEffect(() => setCurrency(detectCurrency()), []);

  return (
    <div>
      <div className="mb-8 flex justify-center">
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
      <div role="radiogroup" aria-label="Plan" className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {PLANS.map((p) => (
          <div
            key={p.id}
            role="radio"
            aria-checked={selected === p.id}
            tabIndex={0}
            onClick={() => setSelected(p.id)}
            onKeyDown={(e) => {
              if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) {
                e.preventDefault();
                setSelected(p.id);
              }
            }}
            className={cn(
              "relative flex cursor-pointer flex-col rounded-2xl border bg-surface p-6 outline-none transition-colors focus-visible:ring-2 focus-visible:ring-fix/60",
              selected === p.id
                ? "border-fix ring-1 ring-fix/40 shadow-[0_0_0_1px_rgb(99_102_241/0.25),0_20px_60px_-30px_rgb(99_102_241/0.6)]"
                : "border-line hover:border-fix/40",
            )}
          >
            {p.featured && (
              <span className="absolute -top-2.5 left-6 rounded-full bg-fix px-2.5 py-0.5 text-[11px] font-semibold text-white">
                Most popular for launches
              </span>
            )}
            <h3 className="font-semibold">{p.name}</h3>
            <p className="mt-1 text-sm text-muted">{p.blurb}</p>
            <div className="mt-5 flex items-baseline gap-1">
              <span className="font-mono text-4xl font-semibold tracking-tight">{currency === "USD" ? p.usd : p.inr}</span>
              {p.cadence && <span className="text-sm text-faint">{p.cadence}</span>}
            </div>
            <ul className="mt-6 flex-1 space-y-2.5 text-sm">
              {p.features.map((f) => (
                <li key={f} className="flex gap-2 text-muted">
                  <Check className="mt-0.5 size-4 shrink-0 text-pass" />
                  {f}
                </li>
              ))}
            </ul>
            <Link href={p.href} className={cn(buttonClass(selected === p.id ? "fix" : "outline"), "mt-6 w-full")}>
              {p.cta}
            </Link>
          </div>
        ))}
      </div>
      <p className="mt-6 text-center text-xs text-faint">
        {currency === "INR" ? "Prices in Indian rupees, payable by UPI or card." : "Prices in US dollars."} Taxes may apply.
      </p>
    </div>
  );
}
