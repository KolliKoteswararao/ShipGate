"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { api, describeError } from "./api";
import type { Accepted, Project, ProjectSummary } from "./types";

/** Starts a full workspace scan of a project's repo and/or URL. */
export function useProjectScan(orgId: string | undefined) {
  const router = useRouter();
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const start = async (p: Pick<Project | ProjectSummary, "id" | "repo_full_name" | "staging_url">) => {
    if (!orgId || busyId) return;
    if (!p.repo_full_name && !p.staging_url) {
      setError("Add a GitHub repo or a URL to this project before scanning.");
      return;
    }
    setBusyId(p.id);
    setError(null);
    try {
      const body: Record<string, string> = { org_id: orgId, project_id: p.id };
      if (p.repo_full_name) body.repo = p.repo_full_name;
      if (p.staging_url) body.target_url = p.staging_url;
      const res = await api<Accepted>("/api/v1/scans", { method: "POST", body });
      router.push(`/scan/${res.scan_id}`);
    } catch (e) {
      setError(describeError(e));
      setBusyId(null);
    }
  };

  return { start, busyId, error };
}
