"use client";

import { ArrowRight, Check, Globe } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { api, describeError } from "@/lib/api";
import { FOCUS_SCAN_EVENT } from "@/lib/commands";
import { useSession } from "@/lib/session";
import type { Accepted } from "@/lib/types";
import { normalizeRepo, normalizeUrl } from "@/lib/validation";
import { cn, Spinner, GithubIcon } from "./ui";

type Mode = "url" | "repo";

export function HeroScanBar() {
  const router = useRouter();
  const { me, org } = useSession();
  const [mode, setMode] = useState<Mode>("url");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const hintId = useId();

  useEffect(() => {
    const focus = () => input.current?.focus();
    window.addEventListener(FOCUS_SCAN_EVENT, focus);
    return () => window.removeEventListener(FOCUS_SCAN_EVENT, focus);
  }, []);

  const normalized = useMemo(
    () => (mode === "url" ? normalizeUrl(value) : normalizeRepo(value)),
    [mode, value],
  );
  const showInvalid = value.trim().length > 3 && !normalized;

  // Pasting a GitHub link into URL mode switches to repo mode automatically.
  const onChange = (v: string) => {
    setError(null);
    if (mode === "url" && /^(https?:\/\/)?(www\.)?github\.com\/[^/]+\/[^/]+/i.test(v.trim())) setMode("repo");
    setValue(v);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!normalized || busy) return;
    setBusy(true);
    setError(null);
    const target = mode === "url" ? { target_url: normalized } : { repo: normalized };
    try {
      // Signed-in users scan inside their org (enables re-verify and history);
      // everyone else gets an anonymous guest scan with no login wall.
      const res =
        me && org
          ? await api<Accepted>("/api/v1/scans", { method: "POST", body: { org_id: org.id, ...target } })
          : await api<Accepted>("/api/v1/scans/guest", { method: "POST", body: target });
      router.push(`/scan/${res.scan_id}`);
    } catch (err) {
      setError(describeError(err));
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="w-full" noValidate>
      <div className="mb-3 flex justify-center">
        <div role="tablist" aria-label="Scan target" className="inline-flex rounded-xl border border-line bg-surface p-1">
          {(
            [
              ["url", "Live URL", Globe],
              ["repo", "GitHub Repo", GithubIcon],
            ] as const
          ).map(([m, label, Icon]) => (
            <button
              key={m}
              type="button"
              role="tab"
              aria-selected={mode === m}
              onClick={() => {
                setMode(m);
                setError(null);
                input.current?.focus();
              }}
              className={cn(
                "flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-sm transition-colors",
                mode === m ? "bg-hover text-fg shadow-sm" : "text-muted hover:text-fg",
              )}
            >
              <Icon className="size-4" />
              {label}
            </button>
          ))}
        </div>
      </div>

      <div
        className={cn(
          "group relative flex flex-col gap-2 rounded-2xl border bg-surface p-2 transition-colors sm:flex-row sm:items-center",
          showInvalid ? "border-crit/60" : "border-line",
          "animate-glow",
        )}
      >
        <label htmlFor="hero-target" className="sr-only">
          {mode === "url" ? "Live app URL" : "Public GitHub repository"}
        </label>
        <div className="flex min-w-0 flex-1 items-center gap-3 px-3">
          {mode === "url" ? <Globe className="size-5 shrink-0 text-faint" /> : <GithubIcon className="size-5 shrink-0 text-faint" />}
          <input
            id="hero-target"
            ref={input}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder={mode === "url" ? "https://your-app.vercel.app" : "owner/repo  or  https://github.com/owner/repo"}
            autoComplete="off"
            spellCheck={false}
            inputMode="url"
            aria-invalid={showInvalid}
            aria-describedby={hintId}
            className="h-12 w-full min-w-0 bg-transparent font-mono text-sm text-fg outline-none placeholder:text-faint"
          />
          {normalized && <Check className="size-4 shrink-0 text-pass" aria-label="Looks valid" />}
        </div>
        <button
          type="submit"
          disabled={!normalized || busy}
          className={cn(
            "relative inline-flex h-12 items-center justify-center gap-2 overflow-hidden rounded-xl bg-fix px-5 text-sm font-semibold text-white transition-[background,transform,opacity] active:scale-[0.98] disabled:opacity-50",
            normalized && !busy && "hover:bg-indigo-500",
          )}
        >
          {normalized && !busy && <span className="absolute inset-0 animate-pulse bg-white/10" aria-hidden />}
          {busy ? <Spinner /> : null}
          <span className="relative">{busy ? "Launching sandboxes…" : "Run 60s Pre-Flight Scan"}</span>
          {!busy && <ArrowRight className="relative size-4" />}
        </button>
      </div>

      <p id={hintId} className={cn("mt-3 min-h-5 text-center text-xs", error || showInvalid ? "text-crit" : "text-faint")} role={error ? "alert" : undefined}>
        {error ??
          (showInvalid
            ? mode === "url"
              ? "Enter a public http(s) address, like https://example.com"
              : "Enter a public repository as owner/name"
            : me
              ? "Scans run in your workspace, so you can re-verify fixes and track history."
              : "No sign-up needed. Static checks run in isolated, network-less sandboxes.")}
      </p>
    </form>
  );
}
