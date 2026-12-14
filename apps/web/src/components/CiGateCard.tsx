"use client";

import { GitPullRequest } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { api, ApiError, describeError } from "@/lib/api";
import type { GithubStatus, Project } from "@/lib/types";
import { Button, buttonClass, cn, Spinner } from "./ui";

/**
 * Turns the CI Ship-Gate on or off: on every pull request ShipGate scans the
 * head and base commits and posts a GitHub Check Run that fails when the PR
 * adds a Critical flaw or a hallucinated package.
 */
export function CiGateCard({
  project,
  github,
  onChange,
}: {
  project: Project;
  github: GithubStatus;
  onChange: (p: Project) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [needsPlan, setNeedsPlan] = useState(false);
  const on = project.ci_gate_enabled;

  const toggle = async () => {
    setBusy(true);
    setError(null);
    setNeedsPlan(false);
    try {
      const r = await api<{ ci_gate_enabled: boolean }>(`/api/v1/orgs/${project.org_id}/projects/${project.id}/ci-gate`, {
        method: "PUT",
        body: { enabled: !on },
      });
      onChange({ ...project, ci_gate_enabled: r.ci_gate_enabled });
    } catch (e) {
      if (e instanceof ApiError && e.status === 402) setNeedsPlan(true);
      else if (e instanceof ApiError && e.status === 404) setError("Only workspace owners and admins can change the CI Ship-Gate.");
      else setError(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-2xl border border-line bg-surface p-5">
      <div className="flex items-center gap-2">
        <GitPullRequest className="size-5" />
        <h3 className="font-semibold">CI Ship-Gate</h3>
        <span
          className={cn(
            "ml-auto rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset",
            on ? "bg-pass/15 text-pass ring-pass/30" : "bg-hover text-muted ring-line",
          )}
        >
          {on ? "On" : "Off"}
        </span>
      </div>
      <p className="mt-2 text-sm text-muted">
        On every pull request, ShipGate scans the PR and its base and adds a <span className="font-mono text-fg">ShipGate Ship-Gate</span>{" "}
        check. The check fails when the PR introduces a new Critical flaw or a hallucinated package. Make it a required check in your
        branch protection rules to block the merge.
      </p>
      {!github.linked ? (
        <p className="mt-3 text-sm text-faint">Link this project to the GitHub App above first.</p>
      ) : (
        <Button variant={on ? "outline" : "fix"} className="mt-4" disabled={busy} onClick={() => void toggle()}>
          {busy && <Spinner />} {on ? "Turn off" : "Turn on"}
        </Button>
      )}
      {needsPlan && (
        <p className="mt-3 text-sm text-warn" role="alert">
          The CI Ship-Gate needs an Audit Pass for this project or a Solo/Agency plan.{" "}
          <Link href="/billing" className={cn(buttonClass("ghost", "sm"), "underline")}>
            Open Billing
          </Link>
        </p>
      )}
      {error && (
        <p className="mt-3 text-sm text-crit" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
