"use client";

import { useEffect, useMemo, useState } from "react";
import { languageFor, parseUnifiedDiff, type DiffFile, type DiffSide } from "@/lib/diff";
import { highlightLines, type Tok } from "@/lib/highlight";
import { cn } from "./ui";

type Highlighted = Map<string, Tok[][]>; // `${fileIdx}:${hunkIdx}:old|new` -> lines

async function highlightAll(files: DiffFile[]): Promise<Highlighted> {
  const out: Highlighted = new Map();
  await Promise.all(
    files.flatMap((f, fi) => {
      const lang = languageFor(f.newPath !== "/dev/null" ? f.newPath : f.oldPath);
      return f.hunks.flatMap((h, hi) => [
        highlightLines(h.oldLines.join("\n"), lang).then((t) => out.set(`${fi}:${hi}:old`, t)),
        highlightLines(h.newLines.join("\n"), lang).then((t) => out.set(`${fi}:${hi}:new`, t)),
      ]);
    }),
  );
  return out;
}

/** Side-by-side (md and up) or unified (small screens) syntax-highlighted diff. */
export function DiffView({ diff, className }: { diff: string; className?: string }) {
  const files = useMemo(() => parseUnifiedDiff(diff), [diff]);
  const [hl, setHl] = useState<Highlighted | null>(null);

  useEffect(() => {
    let live = true;
    setHl(null);
    void highlightAll(files).then((h) => live && setHl(h));
    return () => {
      live = false;
    };
  }, [files]);

  if (files.length === 0) {
    return <pre className="overflow-x-auto rounded-xl bg-term p-4 font-mono text-xs text-zinc-300">{diff}</pre>;
  }

  return (
    <div className={cn("space-y-4", className)}>
      {files.map((f, fi) => (
        <div key={fi} className="overflow-hidden rounded-xl border border-line bg-surface">
          <div className="flex items-center justify-between border-b border-line bg-hover/60 px-3 py-2 font-mono text-xs">
            <span className="truncate text-muted">{f.newPath === "/dev/null" ? f.oldPath : f.newPath}</span>
            {f.oldPath === "/dev/null" && <span className="text-pass">new file</span>}
          </div>
          {f.hunks.map((h, hi) => {
            // Each side's lines are highlighted as one block; walk them in order.
            const oldToks = hl?.get(`${fi}:${hi}:old`);
            const newToks = hl?.get(`${fi}:${hi}:new`);
            let oi = 0;
            let ni = 0;
            const rows = h.rows.map((r) => {
              const lt = r.left ? oldToks?.[oi++] : undefined;
              const rt = r.right ? newToks?.[ni++] : undefined;
              return { ...r, lt, rt };
            });
            return (
              <div key={hi} className="font-mono text-[12px] leading-5">
                <div className="border-b border-line/60 bg-fix/5 px-3 py-1 text-[11px] text-faint">{h.header}</div>
                {/* split view */}
                <div className="hidden overflow-x-auto md:block">
                  <table className="w-full border-collapse">
                    <tbody>
                      {rows.map((r, i) => (
                        <tr key={i}>
                          <Cell side={r.left} toks={r.lt} />
                          <Cell side={r.right} toks={r.rt} divider />
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {/* unified view */}
                <div className="overflow-x-auto md:hidden">
                  <table className="w-full border-collapse">
                    <tbody>
                      {rows.flatMap((r, i) => {
                        const out = [];
                        if (r.left && r.left.kind !== "ctx") out.push(<tr key={`${i}l`}><Cell side={r.left} toks={r.lt} /></tr>);
                        if (r.right) out.push(<tr key={`${i}r`}><Cell side={r.right} toks={r.rt} /></tr>);
                        return out;
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            );
          })}
        </div>
      ))}
    </div>
  );
}

function Cell({ side, toks, divider }: { side: DiffSide | null; toks?: Tok[]; divider?: boolean }) {
  const bg = side?.kind === "del" ? "bg-crit/10" : side?.kind === "add" ? "bg-pass/10" : "";
  const mark = side?.kind === "del" ? "−" : side?.kind === "add" ? "+" : " ";
  const markCls = side?.kind === "del" ? "text-crit" : side?.kind === "add" ? "text-pass" : "text-faint";
  return (
    <>
      <td
        className={cn(
          "w-10 select-none border-line/60 pr-2 text-right align-top text-[11px] text-faint",
          divider && "border-l",
          bg,
        )}
      >
        {side?.no ?? ""}
      </td>
      <td className={cn("w-4 select-none align-top", markCls, bg)}>{side ? mark : ""}</td>
      <td className={cn("whitespace-pre pr-4 align-top", bg, !side && "bg-hover/40")}>
        {side ? (toks ? toks.map((t, i) => <span key={i} className={t.cls}>{t.text}</span>) : <span className="tk-fg">{side.text}</span>) : null}
      </td>
    </>
  );
}
