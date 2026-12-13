"use client";

import { ArrowLeft, Globe, Play } from "lucide-react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { BadgeEmbedCard } from "@/components/BadgeEmbedCard";
import { CiGateCard } from "@/components/CiGateCard";
import { GithubAppCard } from "@/components/GithubAppCard";
import { SecurityStreakCard } from "@/components/SecurityStreakCard";
import { Button, buttonClass, cn, GradeBadge, Spinner, timeAgo, GithubIcon } from "@/components/ui";
import { api, ApiError, describeError } from "@/lib/api";
import { useSession } from "@/lib/session";
import type { GithubStatus, HistoryPoint, Project, Streak } from "@/lib/types";
import { useProjectScan } from "@/lib/useProjectScan";

const ScoreTimeline = dynamic(() => import("@/components/ScoreTimeline"), {
  ssr: false,
  loading: () => <div className="h-56 animate-pulse rounded-xl bg-hover/50" />,
});

interface ProjectDetail {
  project: Project;
  history: HistoryPoint[];
  streak: Streak;
  github: GithubStatus;
}

function ProjectView() {
  const { id } = useParams<{ id: string }>();
  const search = useSearchParams();
  const router = useRouter();
  const { me, loading } = useSession();
  const [data, setData] = useState<ProjectDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [missing, setMissing] = useState(false);
  const scan = useProjectScan(data?.project.org_id);

  useEffect(() => {
    if (!loading && !me) router.replace(`/auth/signin?next=${encodeURIComponent(`/projects/${id}`)}`);
  }, [loading, me, router, id]);

  useEffect(() => {
    if (!me || !id) return;
    let live = true;
    // The org comes from the link; otherwise try each workspace the user is in.
    const hinted = search.get("org");
    const orgs = [
      ...(hinted ? [hinted] : []),
      ...me.organizations.map((o) => o.id).filter((o) => o !== hinted),
    ];
    (async () => {
      for (const org of orgs) {
        try {
          const d = await api<ProjectDetail>(`/api/v1/orgs/${org}/projects/${id}`);
          if (live) setData(d);
          return;
        } catch (e) {
          if (!(e instanceof ApiError) || e.status !== 404) {
            if (live) setError(describeError(e));
            return;
          }
        }
      }
      if (live) setMissing(true);
    })();
    return () => {
      live = false;
    };
  }, [me, id, search]);

  if (missing) {
    return (
      <main className="mx-auto max-w-lg px-4 py-32 text-center">
        <h1 className="text-xl font-semibold">Project not found</h1>
        <p className="mt-2 text-sm text-muted">It doesn't exist, or it belongs to a workspace you are not a member of.</p>
        <Link href="/dashboard" className={cn(buttonClass("primary"), "mt-6")}>Back to dashboard</Link>
      </main>
    );
  }

  if (!data) {
    return (
      <main className="mx-auto max-w-7xl px-4 py-10 text-sm text-muted sm:px-6">
        {error ? <span className="text-crit">{error}</span> : <span className="flex items-center gap-3"><Spinner className="text-fix" /> Loading project…</span>}
      </main>
    );
  }

  const { project, history, streak, github } = data;
  const latest = history[0];

  return (
    <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
      <Link href="/dashboard" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg">
        <ArrowLeft className="size-4" /> Dashboard
      </Link>
      <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-3">
            <h1 className="truncate text-2xl font-semibold tracking-tight">{project.name}</h1>
            <GradeBadge grade={latest?.grade ?? null} blocked={latest?.launch_blocked ?? true} />
          </div>
          <div className="mt-2 flex flex-wrap gap-x-5 gap-y-1 font-mono text-xs text-muted">
            {project.repo_full_name && (
              <span className="flex items-center gap-1.5"><GithubIcon className="size-3.5" />{project.repo_full_name}</span>
            )}
            {project.staging_url && (
              <span className="flex items-center gap-1.5"><Globe className="size-3.5" />{project.staging_url}</span>
            )}
            {latest?.completed_at && <span>last verified {timeAgo(latest.completed_at)}</span>}
          </div>
        </div>
        <Button variant="fix" onClick={() => void scan.start(project)} disabled={scan.busyId !== null}>
          {scan.busyId ? <Spinner /> : <Play className="size-4" />} Run full 19-point scan
        </Button>
      </div>
      {scan.error && <p className="mb-4 text-sm text-crit" role="alert">{scan.error}</p>}

      <SecurityStreakCard streak={streak} />

      <section className="mt-6 rounded-2xl border border-line bg-surface p-5">
        <h2 className="font-semibold">Commit regression timeline</h2>
        <p className="mb-4 text-sm text-muted">Every completed scan of this project. Click a point to open it.</p>
        <ScoreTimeline history={history} />
      </section>

      <section className="mt-6">
        <GithubAppCard project={project} github={github} onChange={(p, g) => setData((d) => (d ? { ...d, project: p, github: g } : d))} />
      </section>

      <section className="mt-6">
        <CiGateCard project={project} github={github} onChange={(p) => setData((d) => (d ? { ...d, project: p } : d))} />
      </section>

      <section className="mt-6 grid gap-6 lg:grid-cols-2">
        <BadgeEmbedCard slug={project.slug} name={project.name} isPublic={project.badge_public} />
        <div className="rounded-2xl border border-line bg-surface p-5">
          <h3 className="font-semibold">Recent scans</h3>
          {history.length === 0 ? (
            <p className="mt-3 text-sm text-muted">No completed scans yet.</p>
          ) : (
            <ul className="mt-3 divide-y divide-line">
              {history.slice(0, 8).map((h) => (
                <li key={h.scan_id}>
                  <Link href={`/scan/${h.scan_id}`} className="flex items-center gap-3 py-2.5 text-sm hover:text-fg">
                    <GradeBadge grade={h.grade} blocked={h.launch_blocked} />
                    <span className="font-mono text-xs text-muted">{h.score}/100</span>
                    {h.commit_sha && <span className="font-mono text-xs text-faint">{h.commit_sha.slice(0, 7)}</span>}
                    <span className="ml-auto text-xs text-faint">{timeAgo(h.completed_at)}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>
    </main>
  );
}

export default function ProjectPage() {
  return (
    <Suspense>
      <ProjectView />
    </Suspense>
  );
}
