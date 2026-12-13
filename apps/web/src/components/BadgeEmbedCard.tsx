"use client";

import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { apiUrl } from "@/lib/api";
import { cn } from "./ui";

type Format = "markdown" | "html";

/** Copyable Markdown/HTML snippet for a project's live verification badge. */
export function BadgeEmbedCard({ slug, name, isPublic }: { slug: string; name: string; isPublic: boolean }) {
  const [format, setFormat] = useState<Format>("markdown");
  const [copied, setCopied] = useState(false);
  const src = apiUrl(`/api/v1/badge/${slug}.svg`);
  const link = typeof window === "undefined" ? "" : window.location.origin;
  const alt = `ShipGate verified: ${name}`;
  const snippet =
    format === "markdown"
      ? `[![${alt.replace(/[[\]]/g, "")}](${src})](${link})`
      : `<a href="${link}"><img src="${src}" alt="${alt.replace(/"/g, "&quot;")}" height="20"></a>`;

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(snippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="rounded-2xl border border-line bg-surface p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-semibold">Verified badge</h3>
          <p className="text-sm text-muted">Shows your live grade and last verified date. Updates every 5 minutes.</p>
        </div>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        {isPublic && <img src={src} alt={alt} height={20} className="h-5" />}
      </div>
      {!isPublic ? (
        <p className="mt-4 text-sm text-warn">This project's badge is private, so the image will not load for visitors.</p>
      ) : null}
      <div className="mt-4 flex gap-1 text-xs" role="tablist" aria-label="Snippet format">
        {(["markdown", "html"] as const).map((f) => (
          <button
            key={f}
            type="button"
            role="tab"
            aria-selected={format === f}
            onClick={() => setFormat(f)}
            className={cn("rounded-md px-2.5 py-1 font-mono", format === f ? "bg-hover text-fg" : "text-muted hover:text-fg")}
          >
            {f === "markdown" ? "Markdown" : "HTML"}
          </button>
        ))}
      </div>
      <div className="mt-2 flex items-stretch gap-2">
        <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap rounded-lg border border-line bg-bg px-3 py-2 font-mono text-[11px] text-muted">
          {snippet}
        </code>
        <button
          type="button"
          onClick={copy}
          className="grid w-10 shrink-0 place-items-center rounded-lg border border-line text-muted hover:bg-hover hover:text-fg"
          aria-label="Copy badge snippet"
        >
          {copied ? <Check className="size-4 text-pass" /> : <Copy className="size-4" />}
        </button>
      </div>
    </div>
  );
}
