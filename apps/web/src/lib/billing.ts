// Plans, prices and the plain-English text for "this needs a paid plan".
// Prices are display-only: the API charges the provider's configured price.

export type Currency = "USD" | "INR";
export type Sku = "audit_pass" | "solo_monthly" | "agency_monthly";
export type Provider = "stripe" | "razorpay";

export interface PaidPlan {
  sku: Sku;
  name: string;
  usd: string;
  inr: string;
  cadence: string;
  blurb: string;
  features: string[];
  featured?: boolean;
}

export const PAID_PLANS: PaidPlan[] = [
  {
    sku: "audit_pass",
    name: "Audit Pass",
    usd: "$39",
    inr: "₹2,999",
    cadence: "one-time",
    blurb: "One project for 30 days, ready for launch day.",
    features: ["Private repo scans", "AI fixes and 1-click fix PRs", "CI Ship-Gate on pull requests", "Signed PDF certificate"],
    featured: true,
  },
  {
    sku: "solo_monthly",
    name: "Solo",
    usd: "$19",
    inr: "₹1,499",
    cadence: "/mo",
    blurb: "Every project in this workspace, continuously.",
    features: ["Unlimited private scans", "AI fixes and fix PRs", "CI Ship-Gate on pull requests", "Security streak & timeline"],
  },
  {
    sku: "agency_monthly",
    name: "Agency",
    usd: "$79",
    inr: "₹6,499",
    cadence: "/mo",
    blurb: "Client apps with your brand on the certificate.",
    features: ["Everything in Solo", "White-label PDF certificates", "Multiple client projects", "Team members"],
  },
];

/** USD is charged through Stripe, INR (UPI or card) through Razorpay. */
export function providerFor(c: Currency): Provider {
  return c === "INR" ? "razorpay" : "stripe";
}

export function detectCurrency(): Currency {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (tz === "Asia/Kolkata" || tz === "Asia/Calcutta") return "INR";
    if (navigator.languages?.some((l) => /-IN$/i.test(l))) return "INR";
  } catch {
    /* fall through */
  }
  return "USD";
}

export function isSku(s: string | null): s is Sku {
  return s === "audit_pass" || s === "solo_monthly" || s === "agency_monthly";
}

const PLAN_TEXT = {
  plan_required_ai:
    "AI fixes need an Audit Pass for this project or a Solo/Agency plan (or your own Claude key in Settings). See the Billing page.",
  plan_required_pr: "1-click fix pull requests need an Audit Pass for this project or a Solo/Agency plan. See the Billing page.",
  plan_required_private:
    "Private repositories can be scanned with an Audit Pass for this project or a Solo/Agency plan. Buy one on the Billing page, then scan again.",
  plan_required_ci: "The CI Ship-Gate needs an Audit Pass for this project or a Solo/Agency plan. See the Billing page.",
} as const;

/** Text for the API's 402 `plan_required_*` codes. */
export const PLAN_REQUIRED: Readonly<Record<string, string>> = PLAN_TEXT;
export const PRIVATE_SCAN_PLAN_TEXT = PLAN_TEXT.plan_required_private;

export interface Entitlement {
  id: string;
  project_id: string | null;
  kind: "audit_pass" | "solo_sub" | "agency_sub";
  provider: Provider;
  active: boolean;
  valid_until: string;
  created_at: string;
}

export interface BillingStatus {
  tier: "free" | "solo" | "agency";
  role: "owner" | "admin" | "member";
  entitlements: Entitlement[];
  providers: { stripe: boolean; razorpay: boolean };
  ci_gate_available: boolean;
}

export const KIND_LABEL: Record<Entitlement["kind"], string> = {
  audit_pass: "Audit Pass",
  solo_sub: "Solo plan",
  agency_sub: "Agency plan",
};
