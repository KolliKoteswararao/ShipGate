"use client";

import { ArrowUpRight, FolderPlus, Globe, Play, Plus, Radar } from "lucide-react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ProjectForm } from "@/components/ProjectForm";
import { SecurityStreakCard } from "@/components/SecurityStreakCard";
import { Button, buttonClass, cn, GradeBadge, Spinner, timeAgo, GithubIcon } from "@/components/ui";
import { api, describeError } from "@/lib/api";
import { FOCUS_SCAN_EVENT, usePageCommands, type PaletteCommand } from "@/lib/commands";
import { useSession } from "@/lib/session";
import type { HistoryPoint, ProjectSummary, ScanSummary, Streak } from "@/lib/types";
import { useProjectScan } from "@/lib/useProjectScan";

const ScoreTimeline = dynamic(() => import("@/components/ScoreTimeline"), {
  ssr: false,
  loading: () => <div className="h-56 animate-pulse rounded-xl bg-hover/50" />,
});

export default function DashboardPage() {
  const router = useRouter();
  const { me, loading, org, setOrgId } = useSession();
  const [projects, setProjects] = useState<ProjectSummary[] | null>(null);
  const [streak, setStreak] = useState<Streak | null>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [timelineId, setTimelineId] = useState<string | null>(null);
  const [history, setHistory] = useState<HistoryPoint[] | null>(null);
  const scan = useProjectScan(org?.id);

  useEffect(() => {
    if (!loading && !me) router.replace("/auth/signin?next=/dashboard");
  }, [loading, me, router]);

  const load = useCallback(async () => {
    if (!org) return;
    try {
      const [p, s] = await Promise.all([
        api<{ projects: ProjectSummary[]; streak: Streak }>(`/api/v1/orgs/${org.id}/projects`),
        api<{ scans: ScanSummary[] }>(`/api/v1/orgs/${org.id}/scans`),
      ]);
      setProjects(p.projects);
      setStreak(p.streak);
      setScans(s.scans);
      setError(null);
      setTimelineId((cur) => cur ?? p.projects.find((x) => x.latest_completed_at)?.id ?? p.projects[0]?.id ?? null);
    } catch (e) {
      setError(describeError(e));
    }
  }, [org]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!org || !timelineId) {
      setHistory(null);
      return;
    }
    let live = true;
    api<{ history: HistoryPoint[] }>(`/api/v1/orgs/${org.id}/projects/${timelineId}`)
      .then((r) => live && setHistory(r.history))
      .catch(() => live && setHistory([]));
    return () => {
      live = false;
    };
  }, [org, timelineId]);

  const projectName = useMemo(() => Object.fromEntries((projects ?? []).map((p) => [p.id, p.name])), [projects]);

  const commands = useMemo<PaletteCommand[]>(
    () => [
      { id: "new-project", group: "Dashboard", label: "Create a new project", keywords: ["add", "project"], run: () => setCreating(true) },
      ...(projects ?? [])
        .filter((p) => p.repo_full_name || p.staging_url)
        .map((p) => ({
          id: `scan-${p.id}`,
          group: "Dashboard",
          label: `Scan ${p.name} now`,
          keywords: ["run", "scan", p.slug],
          run: () => void scan.start(p),
        })),
    ],
    [projects, scan],
  );
  usePageCommands("dashboard", commands);

  if (loading || !me) {
    return (
      <main className="mx-auto flex max-w-7xl items-center gap-3 px-4 py-10 text-sm text-muted sm:px-6">
        <Spinner className="text-fix" /> Loading your workspace…
      </main>
    );
  }

  const canCreate = org?.role === "owner" || org?.role === "admin";

  return (
    <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
          <div className="mt-1 flex items-center gap-2 text-sm text-muted">
            {me.organizations.length > 1 ? (
              <select
                value={org?.id}
                onChange={(e) => {
                  setOrgId(e.target.value);
                  setProjects(null);
                  setTimelineId(null);
                }}
                className="rounded-md border border-line bg-surface px-2 py-1 text-sm text-fg"
                aria-label="Workspace"
              >
                {me.organizations.map((o) => (
                  <option key={o.id} value={o.id}>{o.name}</option>
                ))}
              </select>
            ) : (
              <span>{org?.name}</span>
            )}
            <span className="rounded-md border border-line px-1.5 py-0.5 font-mono text-[10px] uppercase">{org?.plan_tier}</span>
          </div>
        </div>
        <div className="flex gap-2">
          <Link
            href="/"
            onClick={() => setTimeout(() => window.dispatchEvent(new Event(FOCUS_SCAN_EVENT)), 300)}
            className={buttonClass("outline")}
          >
            <Radar className="size-4" /> Quick scan
          </Link>
          {canCreate && (
            <Button variant="primary" onClick={() => setCreating(true)}>
              <Plus className="size-4" /> New project
            </Button>
          )}
        </div>
      </div>

      {error && (
        <div className="mb-6 rounded-2xl border border-crit/40 bg-crit/5 p-4 text-sm">
          <span className="text-crit">{error}</span>{" "}
          <button type="button" className="underline" onClick={() => void load()}>Retry</button>
        </div>
      )}
      {scan.error && <p className="mb-4 text-sm text-crit" role="alert">{scan.error}</p>}

      {creating && org && (
        <div className="mb-6 animate-fade-up">
          <ProjectForm
            orgId={org.id}
            onCancel={() => setCreating(false)}
            onCreated={(p) => {
              setCreating(false);
              router.push(`/projects/${p.id}?org=${org.id}`);
            }}
          />
        </div>
      )}

      <SecurityStreakCard streak={streak} />

      <section className="mt-6 rounded-2xl border border-line bg-surface p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-semibold">Commit regression timeline</h2>
            <p className="text-sm text-muted">Ship-Readiness Score across recent scans. Click a point to open that scan.</p>
          </div>
          {projects && projects.length > 1 && (
            <select
              value={timelineId ?? ""}
              onChange={(e) => setTimelineId(e.target.value)}
              className="rounded-md border border-line bg-bg px-2 py-1 text-sm"
              aria-label="Project for timeline"
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          )}
        </div>
        {history === null && projects?.length === 0 ? (
          <div className="grid h-56 place-items-center text-sm text-muted">Create a project to track its score over time.</div>
        ) : history === null ? (
          <div className="h-56 animate-pulse rounded-xl bg-hover/50" />
        ) : (
          <ScoreTimeline history={history} />
        )}
      </section>

      <section className="mt-6">
        <h2 className="mb-3 font-semibold">Projects</h2>
        {projects === null ? (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {[0, 1, 2].map((i) => <div key={i} className="h-36 animate-pulse rounded-2xl border border-line bg-surface" />)}
          </div>
        ) : projects.length === 0 ? (
          <div className="grid place-items-center rounded-2xl border border-dashed border-line px-6 py-14 text-center">
            <FolderPlus className="size-7 text-faint" />
            <p className="mt-3 font-medium">No projects yet</p>
            <p className="mt-1 max-w-sm text-sm text-muted">Add your app's repo or URL to scan it on demand, track its score and earn a verified badge.</p>
            {canCreate && (
              <Button variant="primary" className="mt-5" onClick={() => setCreating(true)}>
                <Plus className="size-4" /> Create your first project
              </Button>
            )}
          </div>
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {projects.map((p) => (
              <div key={p.id} className="group flex flex-col rounded-2xl border border-line bg-surface p-5 transition-colors hover:bg-hover">
                <div className="flex items-start justify-between gap-3">
                  <Link href={`/projects/${p.id}?org=${org?.id}`} className="min-w-0 font-medium hover:underline">
                    <span className="truncate">{p.name}</span>
                  </Link>
                  <GradeBadge grade={p.latest_status === "completed" ? p.latest_grade : null} blocked={p.latest_launch_blocked ?? true} />
                </div>
                <div className="mt-2 space-y-1 text-xs text-muted">
                  {p.repo_full_name && <div className="flex items-center gap-1.5 font-mono"><GithubIcon className="size-3.5" />{p.repo_full_name}</div>}
                  {p.staging_url && <div className="flex items-center gap-1.5 truncate font-mono"><Globe className="size-3.5 shrink-0" /><span className="truncate">{p.staging_url}</span></div>}
                </div>
                <div className="mt-auto flex items-center justify-between gap-2 pt-4 text-xs">
                  <span className="text-faint">
                    {p.latest_status === "running" || p.latest_status === "queued"
                      ? "scanning now"
                      : p.latest_completed_at
                        ? `scanned ${timeAgo(p.latest_completed_at)}`
                        : "never scanned"}
                  </span>
                  <div className="flex gap-1.5">
                    {p.latest_scan_id && (
                      <Link href={`/scan/${p.latest_scan_id}`} className={buttonClass("ghost", "sm")}>
                        Latest <ArrowUpRight className="size-3.5" />
                      </Link>
                    )}
                    <Button size="sm" onClick={() => void scan.start(p)} disabled={scan.busyId !== null}>
                      {scan.busyId === p.id ? <Spinner /> : <Play className="size-3.5" />} Scan
                    </Button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="mt-8">
        <h2 className="mb-3 font-semibold">Recent scans</h2>
        {scans.length === 0 ? (
          <p className="text-sm text-muted">Scans you run while signed in show up here.</p>
        ) : (
          <div className="overflow-hidden rounded-2xl border border-line">
            {scans.map((s, i) => (
              <Link
                key={s.id}
                href={`/scan/${s.id}`}
                className={cn("flex items-center gap-4 bg-surface px-4 py-3 text-sm transition-colors hover:bg-hover", i > 0 && "border-t border-line")}
              >
                <GradeBadge grade={s.status === "completed" ? s.grade : null} blocked={s.launch_blocked} />
                <span className="min-w-0 flex-1 truncate font-mono text-xs">
                  {s.target_repo ?? s.target_url}
                  {s.project_id && projectName[s.project_id] ? <span className="ml-2 font-sans text-faint">{projectName[s.project_id]}</span> : null}
                </span>
                <span className={cn("hidden font-mono text-xs sm:inline", s.status === "failed" ? "text-crit" : s.status === "completed" ? "text-faint" : "text-fix")}>
                  {s.status === "completed" ? `${s.score}/100` : s.status}
                </span>
                <span className="w-16 text-right text-xs text-faint">{timeAgo(s.created_at)}</span>
              </Link>
            ))}
          </div>
        )}
      </section>
    </main>
  );
}
