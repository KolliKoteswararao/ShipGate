"use client";

import { useId, useState, type FormEvent } from "react";
import { api, describeError } from "@/lib/api";
import type { Project } from "@/lib/types";
import { fieldErrors, projectSchema } from "@/lib/validation";
import { Button, cn, Spinner } from "./ui";

export function ProjectForm({ orgId, onCreated, onCancel }: { orgId: string; onCreated: (p: Project) => void; onCancel: () => void }) {
  const [v, setV] = useState({ name: "", repo_full_name: "", staging_url: "" });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const id = useId();

  const check = (nv = v) => {
    const r = projectSchema.safeParse(nv);
    setErrors(r.success ? {} : fieldErrors(r.error));
    return r;
  };

  const set = (k: keyof typeof v, val: string) => {
    const nv = { ...v, [k]: val };
    setV(nv);
    if (errors[k]) check(nv);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = check();
    if (!r.success || busy) return;
    setBusy(true);
    setFormError(null);
    try {
      const body: Record<string, string> = { name: r.data.name };
      if (r.data.repo_full_name) body.repo_full_name = r.data.repo_full_name;
      if (r.data.staging_url) body.staging_url = r.data.staging_url;
      const res = await api<{ project: Project }>(`/api/v1/orgs/${orgId}/projects`, { method: "POST", body });
      onCreated(res.project);
    } catch (err) {
      setFormError(describeError(err));
      setBusy(false);
    }
  };

  const input = (k: keyof typeof v) =>
    cn(
      "h-10 w-full rounded-lg border bg-bg px-3 text-sm outline-none placeholder:text-faint focus:border-fix",
      errors[k] ? "border-crit/70" : "border-line",
    );

  return (
    <form onSubmit={submit} noValidate className="rounded-2xl border border-line bg-surface p-5">
      <h3 className="font-semibold">New project</h3>
      <p className="mt-1 text-sm text-muted">A project groups scans of one app, tracks its score over time and owns its badge.</p>
      <div className="mt-4 grid gap-4 md:grid-cols-3">
        <div>
          <label htmlFor={`${id}-n`} className="mb-1.5 block text-sm font-medium">Name</label>
          <input id={`${id}-n`} value={v.name} onChange={(e) => set("name", e.target.value)} onBlur={() => check()} className={input("name")} placeholder="Acme storefront" maxLength={120} />
          {errors.name && <p className="mt-1 text-xs text-crit">{errors.name}</p>}
        </div>
        <div>
          <label htmlFor={`${id}-r`} className="mb-1.5 block text-sm font-medium">
            GitHub repo <span className="font-normal text-faint">(optional)</span>
          </label>
          <input id={`${id}-r`} value={v.repo_full_name} onChange={(e) => set("repo_full_name", e.target.value)} onBlur={() => check()} className={cn(input("repo_full_name"), "font-mono")} placeholder="owner/name" spellCheck={false} />
          {errors.repo_full_name && <p className="mt-1 text-xs text-crit">{errors.repo_full_name}</p>}
        </div>
        <div>
          <label htmlFor={`${id}-u`} className="mb-1.5 block text-sm font-medium">
            Live or staging URL <span className="font-normal text-faint">(optional)</span>
          </label>
          <input id={`${id}-u`} value={v.staging_url} onChange={(e) => set("staging_url", e.target.value)} onBlur={() => check()} className={cn(input("staging_url"), "font-mono")} placeholder="https://staging.acme.dev" spellCheck={false} inputMode="url" />
          {errors.staging_url && <p className="mt-1 text-xs text-crit">{errors.staging_url}</p>}
        </div>
      </div>
      {formError && <p className="mt-4 text-sm text-crit" role="alert">{formError}</p>}
      <div className="mt-5 flex gap-2">
        <Button type="submit" variant="primary" disabled={busy}>
          {busy && <Spinner />} Create project
        </Button>
        <Button variant="ghost" onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  );
}
