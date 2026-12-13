"use client";

import { AnimatePresence, motion } from "framer-motion";
import { BadgeCheck, Clock, FileDown, GitCommitHorizontal, Globe, Link2, ShieldAlert, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { BadgeEmbedCard } from "@/components/BadgeEmbedCard";
import { BentoSecurityMatrix, type TileState } from "@/components/BentoSecurityMatrix";
import { Celebration } from "@/components/Celebration";
import { FindingDrawer } from "@/components/FindingDrawer";
import { LiveTerminalStream, type LogLine } from "@/components/LiveTerminalStream";
import { ScoreRing } from "@/components/ScoreRing";
import { Button, buttonClass, cn, Spinner, GithubIcon } from "@/components/ui";
import { api, ApiError, apiUrl, describeError } from "@/lib/api";
import { CHECK_BY_KEY, CHECKS, summarize } from "@/lib/checks";
import { usePageCommands, type PaletteCommand } from "@/lib/commands";
import { useSession } from "@/lib/session";
import { useScanStream } from "@/lib/sse";
import { PRIVATE_SCAN_PLAN_TEXT } from "@/lib/billing";
import type { Finding, GithubStatus, Project, ScanDetail, ScanEvent } from "@/lib/types";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_LOG_LINES = 2000;

const FAILURE_TEXT: Record<string, string> = {
  repo_unavailable: "The repository could not be cloned. Check that it exists and is public.",
  repo_clone_failed:
    "The repository could not be downloaded. If it is private, open the project and link it on the GitHub App card first (Install GitHub App, then Link repository), then run the scan again.",
  timeout: "The scan ran out of time.",
  plan_required_private: PRIVATE_SCAN_PLAN_TEXT,
};

function tilesFromFindings(findings: Finding[], complete: boolean): Record<string, TileState> {
  const out: Record<string, TileState> = {};
  for (const c of CHECKS) {
    const s = summarize(findings.filter((f) => f.check_key === c.key));
    if (s) out[c.key] = { phase: "done", status: s.status, severity: s.severity, count: s.count };
    else if (complete) out[c.key] = { phase: "done", status: "skipped", severity: "info", count: 0 };
  }
  return out;
}

export default function ScanPage() {
  const params = useParams<{ id: string }>();
  const id = params?.id ?? "";
  const valid = UUID.test(id);
  const { me } = useSession();

  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [loadError, setLoadError] = useState<{ status: number; message: string } | null>(null);
  const [tiles, setTiles] = useState<Record<string, TileState>>({});
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [runningScore, setRunningScore] = useState<number | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [reverifying, setReverifying] = useState<string | null>(null);
  const [reverifyError, setReverifyError] = useState<string | null>(null);
  const [celebrate, setCelebrate] = useState(false);
  const [badgeOpen, setBadgeOpen] = useState(false);
  const [project, setProject] = useState<Project | null>(null);
  const [github, setGithub] = useState<GithubStatus | null>(null);
  const [certBusy, setCertBusy] = useState(false);
  const [certError, setCertError] = useState<string | null>(null);
  const logSeq = useRef(0);
  const refetchTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const prevVerdict = useRef<{ score: number | null; blocked: boolean } | null>(null);
  // False while replaying a finished scan's history: logs only, tiles stay as stored.
  const liveRef = useRef(true);

  const load = useCallback(async () => {
    if (!valid) return;
    try {
      const d = await api<ScanDetail>(`/api/v1/scans/${id}`);
      setDetail(d);
      setLoadError(null);
      const complete = d.scan.status === "completed" || d.scan.status === "failed";
      setTiles((prev) => {
        const fromDb = tilesFromFindings(d.findings, complete);
        if (complete) return fromDb;
        // While running, keep live "running" phases the stream already set.
        return { ...prev, ...fromDb };
      });
    } catch (e) {
      setLoadError({ status: e instanceof ApiError ? e.status : 0, message: describeError(e) });
    }
  }, [id, valid]);

  useEffect(() => {
    void load();
  }, [load]);

  // Deep link: /scan/<id>#check=access_control opens that check.
  useEffect(() => {
    const m = /check=([a-z_]+)/.exec(window.location.hash);
    if (m?.[1] && CHECK_BY_KEY[m[1]]) setSelected(m[1]);
  }, []);

  const select = useCallback((key: string | null) => {
    setSelected(key);
    const url = key ? `#check=${key}` : window.location.pathname + window.location.search;
    window.history.replaceState(null, "", url);
  }, []);

  const scheduleRefetch = useCallback(() => {
    if (refetchTimer.current) clearTimeout(refetchTimer.current);
    refetchTimer.current = setTimeout(() => void load(), 700);
  }, [load]);

  const log = useCallback((source: string, text: string, tone: LogLine["tone"], ts = "") => {
    setLogs((prev) => {
      const next = [...prev, { id: ++logSeq.current, ts, source, text, tone }];
      return next.length > MAX_LOG_LINES ? next.slice(next.length - MAX_LOG_LINES) : next;
    });
  }, []);

  const onEvent = useCallback(
    (ev: ScanEvent) => {
      switch (ev.type) {
        case "scan_started":
          log("shipgate", `scan started: ${ev.checks} check${ev.checks === 1 ? "" : "s"} in isolated sandboxes`, "system", ev.ts);
          break;
        case "check_started":
          if (liveRef.current) setTiles((t) => ({ ...t, [ev.check_key]: { phase: "running" } }));
          log(ev.check_key, ev.message, "system", ev.ts);
          break;
        case "telemetry_log":
          log(ev.check_key, ev.line, "info", ev.ts);
          break;
        case "check_completed": {
          if (liveRef.current) {
            setTiles((t) => ({
              ...t,
              [ev.check_key]: { phase: "done", status: ev.status, severity: ev.severity, count: ev.finding_count },
            }));
            setRunningScore(ev.running_score);
          }
          const tone = ev.status === "fail" ? "fail" : ev.status === "warn" ? "warn" : ev.status === "pass" ? "pass" : "info";
          const label = CHECK_BY_KEY[ev.check_key]?.name ?? ev.check_key;
          log(
            ev.check_key,
            `${ev.status.toUpperCase()}${ev.status === "fail" || ev.status === "warn" ? ` (${ev.severity})` : ""}: ${label}. Running score ${ev.running_score}`,
            tone,
            ev.ts,
          );
          scheduleRefetch();
          break;
        }
        case "scan_completed":
          if (ev.replayed_from !== "database") {
            log(
              "shipgate",
              `scan complete: score ${ev.score ?? "?"} grade ${ev.grade ?? "?"}${ev.launch_blocked ? ", LAUNCH BLOCKED" : ", cleared for launch"}${ev.duration_ms ? ` in ${(ev.duration_ms / 1000).toFixed(1)}s` : ""}`,
              ev.launch_blocked ? "fail" : "pass",
            );
          }
          setReverifying(null);
          if (refetchTimer.current) clearTimeout(refetchTimer.current);
          void load();
          break;
        case "scan_failed":
          log("shipgate", `scan failed: ${ev.error ?? "unknown error"}`, "fail", ev.ts ?? "");
          setReverifying(null);
          void load();
          break;
      }
    },
    [load, log, scheduleRefetch],
  );

  const { state: streamState, resume } = useScanStream(valid ? id : "", onEvent);

  const scan = detail?.scan ?? null;
  const running = !!scan && (scan.status === "queued" || scan.status === "running" || reverifying !== null);
  liveRef.current = !scan || running;
  const score = running && runningScore !== null ? runningScore : (scan?.score ?? null);
  const grade = running ? (reverifying ? (scan?.grade ?? null) : null) : (scan?.grade ?? null);
  const blocked = scan?.launch_blocked ?? true;

  // Celebrate crossing 90+ with zero blockers after a re-verify.
  useEffect(() => {
    if (!scan || scan.status !== "completed") return;
    const prev = prevVerdict.current;
    const now = { score: scan.score, blocked: scan.launch_blocked };
    prevVerdict.current = now;
    if (prev && (now.score ?? 0) >= 90 && !now.blocked && ((prev.score ?? 0) < 90 || prev.blocked)) {
      setCelebrate(true);
      const t = setTimeout(() => setCelebrate(false), 2600);
      return () => clearTimeout(t);
    }
  }, [scan]);

  // The project (for the badge) when this tenant scan belongs to one.
  useEffect(() => {
    if (!scan?.project_id || !scan.org_id || !me) return;
    api<{ project: Project; github: GithubStatus }>(`/api/v1/orgs/${scan.org_id}/projects/${scan.project_id}`)
      .then((r) => {
        setProject(r.project);
        setGithub(r.github);
      })
      .catch(() => {
        setProject(null);
        setGithub(null);
      });
  }, [scan?.project_id, scan?.org_id, me]);

  const findingsFor = useMemo(() => {
    const m: Record<string, Finding[]> = {};
    for (const f of detail?.findings ?? []) (m[f.check_key] ??= []).push(f);
    return m;
  }, [detail]);

  const runReverify = useCallback(async () => {
    if (!selected || !scan) return;
    setReverifyError(null);
    setReverifying(selected);
    setTiles((t) => ({ ...t, [selected]: { phase: "running" } }));
    try {
      await api(`/api/v1/scans/${scan.id}/reverify/${selected}`, { method: "POST", body: {} });
      setDetail((d) => (d ? { ...d, scan: { ...d.scan, status: "queued" } } : d));
      resume();
    } catch (e) {
      setReverifying(null);
      setReverifyError(describeError(e));
      void load();
    }
  }, [selected, scan, resume, load]);

  // Signed PDF: fetched with the session cookie, then saved from a blob URL.
  const downloadCertificate = useCallback(async () => {
    if (!scan) return;
    setCertError(null);
    setCertBusy(true);
    try {
      const res = await fetch(apiUrl(`/api/v1/scans/${scan.id}/certificate.pdf`), { credentials: "include", cache: "no-store" });
      if (!res.ok) {
        setCertError(
          res.status === 409
            ? "The certificate is available once the scan has completed."
            : res.status === 429
              ? "Too many certificate downloads. Try again in a few minutes."
              : "Couldn't create the certificate. Try again.",
        );
        return;
      }
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = `shipgate-certificate-${scan.id.slice(0, 8)}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch {
      setCertError("Can't reach the ShipGate API. Check your connection and try again.");
    } finally {
      setCertBusy(false);
    }
  }, [scan]);

  const reverifyReason = !scan
    ? null
    : selected === "full_audit"
      ? ("full_audit" as const)
      : !scan.org_id
        ? ("guest" as const)
        : !me
          ? ("not_member" as const)
          : running
            ? ("running" as const)
            : null;

  // Cmd+K: jump straight to failing checks.
  const commands = useMemo<PaletteCommand[]>(() => {
    const failing = CHECKS.filter((c) => tiles[c.key]?.status === "fail" || tiles[c.key]?.status === "warn");
    return [
      ...failing.map((c) => ({
        id: `jump-${c.key}`,
        group: "This scan",
        label: `Open #${c.number} ${c.name}`,
        hint: tiles[c.key]?.status === "fail" ? `fail · ${tiles[c.key]?.severity}` : "warn",
        keywords: [c.key, "finding", "failing"],
        run: () => select(c.key),
      })),
      {
        id: "copy-scan-link",
        group: "This scan",
        label: "Copy link to this scan",
        keywords: ["share", "url"],
        run: () => void navigator.clipboard.writeText(window.location.href.split("#")[0] ?? ""),
      },
    ];
  }, [tiles, select]);
  usePageCommands("scan-page", commands);

  if (!valid || loadError?.status === 404) {
    return (
      <main className="mx-auto grid max-w-lg place-items-center px-4 py-32 text-center">
        <ShieldAlert className="mb-4 size-8 text-faint" />
        <h1 className="text-xl font-semibold">Scan not found</h1>
        <p className="mt-2 text-sm text-muted">
          This scan doesn't exist, or it belongs to a workspace you are not signed in to.
        </p>
        <div className="mt-6 flex gap-2">
          <Link href="/" className={buttonClass("primary")}>Run a new scan</Link>
          {!me && <Link href={`/auth/signin?next=/scan/${valid ? id : ""}`} className={buttonClass("outline")}>Sign in</Link>}
        </div>
      </main>
    );
  }

  if (!detail) {
    return (
      <main className="mx-auto max-w-7xl px-4 py-10 sm:px-6">
        {loadError ? (
          <div className="rounded-2xl border border-crit/40 bg-crit/5 p-6 text-sm">
            <p className="font-medium text-crit">Couldn't load this scan.</p>
            <p className="mt-1 text-muted">{loadError.message}</p>
            <Button className="mt-4" onClick={() => void load()}>Try again</Button>
          </div>
        ) : (
          <div className="flex items-center gap-3 text-sm text-muted">
            <Spinner className="text-fix" /> Loading Mission Control…
          </div>
        )}
      </main>
    );
  }

  const failedText = scan?.status === "failed" ? (FAILURE_TEXT[scan.error_code ?? ""] ?? `The scan failed (${scan.error_code ?? "unknown error"}).`) : null;
  const doneCount = CHECKS.filter((c) => tiles[c.key]?.phase === "done").length;

  return (
    <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
      {/* Telemetry header */}
      <section className="relative overflow-hidden rounded-3xl border border-line bg-surface p-5 sm:p-7">
        <Celebration show={celebrate} />
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center">
          <ScoreRing score={score} grade={grade} blocked={blocked} scanning={running} />
          <div className="min-w-0 flex-1">
            <StatusPill running={running} failed={scan?.status === "failed"} blocked={blocked} />
            <h1 className="mt-3 flex items-center gap-2 truncate font-mono text-lg sm:text-xl">
              {scan?.target_repo ? <GithubIcon className="size-5 shrink-0 text-faint" /> : <Globe className="size-5 shrink-0 text-faint" />}
              <span className="truncate">{scan?.target_repo ?? scan?.target_url}</span>
            </h1>
            {scan?.target_repo && scan.target_url && <p className="truncate font-mono text-xs text-muted">{scan.target_url}</p>}
            <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted">
              <span className="flex items-center gap-1.5">
                <Clock className="size-3.5" />
                {running ? `${doneCount}/19 checks complete` : scan?.completed_at ? new Date(scan.completed_at).toLocaleString() : "queued"}
              </span>
              {scan?.commit_sha && (
                <span className="flex items-center gap-1.5 font-mono">
                  <GitCommitHorizontal className="size-3.5" />
                  {scan.commit_sha.slice(0, 7)}
                </span>
              )}
              <span className="font-mono">{scan?.scan_mode === "guest" ? "guest scan" : "workspace scan"}</span>
            </div>
            {failedText && <p className="mt-3 text-sm text-crit">{failedText}</p>}
            {certError && (
              <p className="mt-3 text-sm text-crit" role="alert">
                {certError}
              </p>
            )}
          </div>
          <div className="flex flex-wrap gap-2 lg:flex-col">
            {scan?.org_id && me ? (
              <Button
                onClick={() => void downloadCertificate()}
                disabled={certBusy || scan.status !== "completed" || running}
                title={scan.status !== "completed" ? "Available once the scan has completed" : "Signed Ed25519 certificate of this scan"}
              >
                {certBusy ? <Spinner /> : <FileDown className="size-4" />} Download PDF Certificate
              </Button>
            ) : (
              <Button disabled title="Certificates are issued for workspace scans. Sign in and scan a project to get one.">
                <FileDown className="size-4" /> Download PDF Certificate
              </Button>
            )}
            {project ? (
              <Button onClick={() => setBadgeOpen((o) => !o)} aria-expanded={badgeOpen}>
                <BadgeCheck className="size-4" /> Embed Verified Badge
              </Button>
            ) : (
              <Button disabled title="Badges belong to projects. Scan a project from your dashboard to get one.">
                <BadgeCheck className="size-4" /> Embed Verified Badge
              </Button>
            )}
          </div>
        </div>
        <AnimatePresence initial={false}>
          {badgeOpen && project && (
            <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }} className="overflow-hidden">
              <div className="pt-5">
                <BadgeEmbedCard slug={project.slug} name={project.name} isPublic={project.badge_public} />
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </section>

      {!scan?.org_id && (
        <div className="mt-4 flex flex-wrap items-center gap-3 rounded-2xl border border-line bg-surface px-5 py-3 text-sm">
          <Link2 className="size-4 text-fix" />
          <span className="text-muted">This guest scan is private to anyone with its link. Create a free account to re-verify fixes and keep history.</span>
          {!me && (
            <Link href="/auth/signup" className={cn(buttonClass("outline", "sm"), "ml-auto")}>
              Create account
            </Link>
          )}
        </div>
      )}

      <section className="mt-6">
        <BentoSecurityMatrix tiles={tiles} onSelect={select} />
      </section>

      <section className="mt-6">
        <LiveTerminalStream lines={logs} state={streamState} />
      </section>

      <FindingDrawer
        checkKey={selected}
        findings={selected ? (findingsFor[selected] ?? []) : []}
        scan={scan}
        tile={selected ? tiles[selected] : undefined}
        reverify={{
          allowed: reverifyReason === null,
          reason: reverifyReason,
          busy: reverifying !== null,
          error: reverifyError,
          run: () => void runReverify(),
        }}
        fix={{
          enabled: !!scan?.org_id && !!scan.target_repo && !!me && !running,
          github,
          projectHref: project ? `/projects/${project.id}?org=${project.org_id}` : null,
        }}
        onClose={() => select(null)}
      />
    </main>
  );
}

function StatusPill({ running, failed, blocked }: { running: boolean; failed: boolean; blocked: boolean }) {
  if (running) {
    return (
      <span className="inline-flex items-center gap-2 rounded-full bg-fix/15 px-3 py-1 font-mono text-xs font-semibold tracking-wider text-fix ring-1 ring-inset ring-fix/30">
        <span className="size-1.5 animate-pulse rounded-full bg-fix" /> SCANNING
      </span>
    );
  }
  if (failed) {
    return (
      <span className="inline-flex items-center gap-2 rounded-full bg-zinc-500/15 px-3 py-1 font-mono text-xs font-semibold tracking-wider text-muted ring-1 ring-inset ring-line">
        SCAN FAILED
      </span>
    );
  }
  if (blocked) {
    return (
      <span className="inline-flex animate-pulse-crit items-center gap-2 rounded-full bg-crit/15 px-3 py-1 font-mono text-xs font-semibold tracking-wider text-crit ring-1 ring-inset ring-crit/40">
        <ShieldAlert className="size-3.5" /> LAUNCH BLOCKED
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2 rounded-full bg-pass/15 px-3 py-1 font-mono text-xs font-semibold tracking-wider text-pass ring-1 ring-inset ring-pass/40 shadow-[0_0_24px_rgb(16_185_129/0.35)]">
      <ShieldCheck className="size-3.5" /> CLEARED FOR LAUNCH
    </span>
  );
}
