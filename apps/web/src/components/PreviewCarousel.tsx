"use client";

import { ChevronLeft, ChevronRight } from "lucide-react";
import { useEffect, useState } from "react";
import { DiffView } from "./DiffView";
import { cn, SeverityBadge } from "./ui";
import type { Severity } from "@/lib/types";

interface Example {
  check: string;
  title: string;
  severity: Severity;
  attack: string;
  diff: string;
}

// Anonymized, representative examples of the flaws ShipGate flags and the
// shape of the fix it proposes. They are illustrations, not customer data.
const EXAMPLES: Example[] = [
  {
    check: "#5 Access Control",
    title: "Supabase table readable by anyone with the anon key",
    severity: "critical",
    attack: "The anon key ships in every browser bundle. Without RLS, GET /rest/v1/notes returns every user's notes.",
    diff: `--- a/supabase/migrations/001_notes.sql
+++ b/supabase/migrations/001_notes.sql
@@ -1,5 +1,13 @@
 create table public.notes (
   id uuid primary key default gen_random_uuid(),
   user_id uuid not null references auth.users(id),
   body text not null
 );
+
+alter table public.notes enable row level security;
+
+create policy "owners read their notes" on public.notes
+  for select using (auth.uid() = user_id);
+
+create policy "owners write their notes" on public.notes
+  for insert with check (auth.uid() = user_id);
`,
  },
  {
    check: "#1 Hidden API Keys",
    title: "Live Stripe secret key bundled into client JavaScript",
    severity: "critical",
    attack: "NEXT_PUBLIC_ variables are inlined into the bundle. Anyone can read sk_live_… and issue refunds.",
    diff: `--- a/app/components/Billing.tsx
+++ b/app/components/Billing.tsx
@@ -1,7 +1,7 @@
 export async function startCheckout(priceId: string) {
-  const res = await fetch("https://api.stripe.com/v1/checkout/sessions", {
+  const res = await fetch("/api/checkout", {
     method: "POST",
-    headers: { Authorization: \`Bearer \${process.env.NEXT_PUBLIC_STRIPE_SECRET}\` },
-    body: new URLSearchParams({ price: priceId, mode: "payment" }),
+    headers: { "Content-Type": "application/json" },
+    body: JSON.stringify({ priceId }),
   });
   return res.json();
 }
`,
  },
  {
    check: "#10 CORS Settings",
    title: "Any origin can make credentialed API calls",
    severity: "high",
    attack: "Reflecting the request Origin with credentials lets a hostile site read a signed-in user's data.",
    diff: `--- a/server.ts
+++ b/server.ts
@@ -3,8 +3,12 @@ import cors from "cors";
 const app = express();

-app.use(cors({ origin: true, credentials: true }));
+const allowed = (process.env.ALLOWED_ORIGINS ?? "").split(",").filter(Boolean);
+app.use(cors({
+  origin: (origin, cb) => cb(null, !origin || allowed.includes(origin)),
+  credentials: true,
+}));

 app.get("/api/me", requireAuth, (req, res) => {
   res.json(req.user);
 });
`,
  },
];

export function PreviewCarousel() {
  const [i, setI] = useState(0);
  const [paused, setPaused] = useState(false);
  const ex = EXAMPLES[i]!;

  useEffect(() => {
    if (paused) return;
    const t = setInterval(() => setI((n) => (n + 1) % EXAMPLES.length), 7000);
    return () => clearInterval(t);
  }, [paused]);

  const go = (d: number) => setI((n) => (n + d + EXAMPLES.length) % EXAMPLES.length);

  return (
    <div
      className="rounded-2xl border border-line bg-surface p-4 sm:p-6"
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
    >
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="mb-1 flex items-center gap-2 font-mono text-xs text-faint">
            <span>{ex.check}</span>
            <SeverityBadge severity={ex.severity} />
          </div>
          <h3 className="text-lg font-semibold">{ex.title}</h3>
          <p className="mt-1 max-w-2xl text-sm text-muted">{ex.attack}</p>
        </div>
        <div className="flex items-center gap-1">
          <button type="button" onClick={() => go(-1)} className="grid size-8 place-items-center rounded-lg border border-line text-muted hover:bg-hover hover:text-fg" aria-label="Previous example">
            <ChevronLeft className="size-4" />
          </button>
          <button type="button" onClick={() => go(1)} className="grid size-8 place-items-center rounded-lg border border-line text-muted hover:bg-hover hover:text-fg" aria-label="Next example">
            <ChevronRight className="size-4" />
          </button>
        </div>
      </div>
      <div key={i} className="animate-fade-up">
        <DiffView diff={ex.diff} />
      </div>
      <div className="mt-4 flex justify-center gap-1.5" role="tablist" aria-label="Examples">
        {EXAMPLES.map((e, n) => (
          <button
            key={e.title}
            type="button"
            role="tab"
            aria-selected={n === i}
            aria-label={e.title}
            onClick={() => setI(n)}
            className={cn("h-1.5 rounded-full transition-all", n === i ? "w-6 bg-fix" : "w-1.5 bg-line hover:bg-faint")}
          />
        ))}
      </div>
    </div>
  );
}
