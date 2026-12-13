"use client";

import { CheckCircle2, ExternalLink, Link2, Unlink } from "lucide-react";
import { useState } from "react";
import { api, ApiError, apiUrl, describeError } from "@/lib/api";
import type { GithubStatus, Project } from "@/lib/types";
import { Button, buttonClass, cn, GithubIcon, Spinner, timeAgo } from "./ui";

type Problem = "sign_in" | "not_installed" | null;

/**
 * Links a project's repository to the ShipGate GitHub App so fixes can be
 * opened as pull requests (and private repositories can be scanned).
 */
export function GithubAppCard({
  project,
  github,
  onChange,
}: {
  project: Project;
  github: GithubStatus;
  onChange: (p: Project, g: GithubStatus) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [problem, setProblem] = useState<Problem>(null);
  const path = `/api/v1/orgs/${project.org_id}/projects/${project.id}/github`;

  const call = async (method: "POST" | "DELETE") => {
    setBusy(true);
    setError(null);
    setProblem(null);
    try {
      const r = await api<{ project: Project; github: GithubStatus }>(path, { method, body: method === "POST" ? {} : undefined });
      onChange(r.project, r.github);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && e.message === "github_sign_in_required") setProblem("sign_in");
      else if (e instanceof ApiError && e.status === 409 && e.message === "github_app_not_installed") setProblem("not_installed");
      else if (e instanceof ApiError && e.status === 404) setError("Only workspace owners and admins can change the GitHub link.");
      else setError(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-2xl border border-line bg-surface p-5">
      <div className="flex items-center gap-2">
        <GithubIcon className="size-5" />
        <h3 className="font-semibold">GitHub App</h3>
        {github.linked && (
          <span className="ml-auto inline-flex items-center gap-1.5 rounded-full bg-pass/15 px-2.5 py-0.5 text-xs font-medium text-pass ring-1 ring-inset ring-pass/30">
            <CheckCircle2 className="size-3.5" /> Linked
          </span>
        )}
      </div>
      <p className="mt-2 text-sm text-muted">
        Lets ShipGate open 1-click fix pull requests on <span className="font-mono text-fg">{project.repo_full_name ?? "this project's repository"}</span>{" "}
        and scan it if it is private. ShipGate only ever pushes <span className="font-mono">shipgate/fix-*</span> branches.
      </p>

      {!github.configured ? (
        <p className="mt-4 rounded-xl border border-dashed border-line p-3 text-sm text-muted">
          The GitHub App is not configured on this ShipGate server yet (see <span className="font-mono">GITHUB_APP_*</span> in the setup
          guide).
        </p>
      ) : !project.repo_full_name ? (
        <p className="mt-4 text-sm text-muted">Add a repository to this project to link it.</p>
      ) : github.linked ? (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          {github.linked_at && <span className="text-xs text-faint">linked {timeAgo(github.linked_at)}</span>}
          <Button size="sm" className="ml-auto" onClick={() => void call("DELETE")} disabled={busy}>
            {busy ? <Spinner /> : <Unlink className="size-3.5" />} Unlink
          </Button>
        </div>
      ) : (
        <div className="mt-4 space-y-3">
          <ol className="list-decimal space-y-1 pl-5 text-sm text-muted">
            <li>
              Install the app on <span className="font-mono text-fg">{project.repo_full_name}</span>.
            </li>
            <li>Come back and press Link. ShipGate checks you can push to the repository first.</li>
          </ol>
          <div className="flex flex-wrap gap-2">
            {github.install_url && (
              <a href={github.install_url} target="_blank" rel="noopener noreferrer" className={buttonClass("outline", "sm")}>
                Install GitHub App <ExternalLink className="size-3.5" />
              </a>
            )}
            <Button variant="fix" size="sm" onClick={() => void call("POST")} disabled={busy}>
              {busy ? <Spinner /> : <Link2 className="size-3.5" />} Link repository
            </Button>
          </div>
        </div>
      )}

      {problem === "sign_in" && (
        <div className="mt-4 rounded-xl border border-warn/40 bg-warn/5 p-3 text-sm">
          <p>Connect your GitHub account first, so ShipGate can confirm you can push to this repository.</p>
          <a href={apiUrl("/api/v1/auth/github?mode=link")} className={cn(buttonClass("outline", "sm"), "mt-2")}>
            <GithubIcon className="size-3.5" /> Connect GitHub
          </a>
        </div>
      )}
      {problem === "not_installed" && (
        <div className="mt-4 rounded-xl border border-warn/40 bg-warn/5 p-3 text-sm">
          <p>The ShipGate GitHub App is not installed on this repository yet. Install it, then press Link again.</p>
          {github.install_url && (
            <a href={github.install_url} target="_blank" rel="noopener noreferrer" className={cn(buttonClass("outline", "sm"), "mt-2")}>
              Install GitHub App <ExternalLink className="size-3.5" />
            </a>
          )}
        </div>
      )}
      {error && (
        <p className="mt-3 text-sm text-crit" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
