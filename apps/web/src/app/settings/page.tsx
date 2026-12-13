"use client";

import { CheckCircle2, KeyRound, Palette, Trash2 } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useId, useState, type FormEvent, type ReactNode } from "react";
import { Button, cn, GithubIcon, Spinner } from "@/components/ui";
import { api, apiUrl, describeError } from "@/lib/api";
import { useSession } from "@/lib/session";
import type { OrgSettings } from "@/lib/types";

const FIELD = "h-11 w-full rounded-lg border border-line bg-bg px-3 text-sm outline-none transition-colors placeholder:text-faint focus:border-fix";

function Notice({ tone, children }: { tone: "pass" | "warn"; children: ReactNode }) {
  return (
    <div
      role="status"
      className={cn(
        "mb-6 rounded-xl border p-3 text-sm",
        tone === "pass" ? "border-pass/40 bg-pass/5 text-pass" : "border-warn/40 bg-warn/5 text-warn",
      )}
    >
      {children}
    </div>
  );
}

function SettingsView() {
  const { me, loading, org, setOrgId } = useSession();
  const router = useRouter();
  const search = useSearchParams();
  const [data, setData] = useState<OrgSettings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const githubResult = search.get("github");

  useEffect(() => {
    if (!loading && !me) router.replace(`/auth/signin?next=${encodeURIComponent("/settings")}`);
  }, [loading, me, router]);

  const load = useCallback(async () => {
    if (!org) return;
    try {
      setData(await api<OrgSettings>(`/api/v1/orgs/${org.id}/settings`));
      setError(null);
    } catch (e) {
      setError(describeError(e));
    }
  }, [org]);

  useEffect(() => {
    setData(null);
    void load();
  }, [load]);

  if (!me || !org) {
    return (
      <main className="mx-auto max-w-3xl px-4 py-10 text-sm text-muted">
        <span className="flex items-center gap-3">
          <Spinner className="text-fix" /> Loading settings…
        </span>
      </main>
    );
  }

  const admin = data?.role === "owner" || data?.role === "admin";

  return (
    <main className="mx-auto max-w-3xl px-4 py-8 sm:px-6">
      <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
          <p className="mt-1 text-sm text-muted">Workspace AI key, white-label branding and your GitHub connection.</p>
        </div>
        {me.organizations.length > 1 && (
          <select
            value={org.id}
            onChange={(e) => setOrgId(e.target.value)}
            className="rounded-md border border-line bg-surface px-2 py-1 text-sm text-fg"
            aria-label="Workspace"
          >
            {me.organizations.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </select>
        )}
      </div>

      {githubResult === "connected" && <Notice tone="pass">Your GitHub account is connected. You can now link projects to the GitHub App.</Notice>}
      {githubResult === "linked_elsewhere" && (
        <Notice tone="warn">That GitHub account is already connected to a different ShipGate account. Sign in with it, or use another GitHub account.</Notice>
      )}
      {error && (
        <p className="mb-6 text-sm text-crit" role="alert">
          {error}
        </p>
      )}

      <div className="space-y-6">
        <section className="rounded-2xl border border-line bg-surface p-5">
          <div className="flex items-center gap-2">
            <GithubIcon className="size-5" />
            <h2 className="font-semibold">GitHub account</h2>
            {data?.github.account_connected && (
              <span className="ml-auto inline-flex items-center gap-1.5 rounded-full bg-pass/15 px-2.5 py-0.5 text-xs font-medium text-pass ring-1 ring-inset ring-pass/30">
                <CheckCircle2 className="size-3.5" /> Connected
              </span>
            )}
          </div>
          <p className="mt-2 text-sm text-muted">
            Connect the GitHub account you push with. ShipGate uses it only to confirm you can push to a repository before linking it to the
            GitHub App.
          </p>
          {data?.github.account_connected && (
            <p className="mt-2 text-sm text-muted">
              Next: open a project and use its <span className="font-medium text-fg">GitHub App</span> card to install the app and press{" "}
              <span className="font-medium text-fg">Link repository</span>. Private repositories can only be scanned after that.
            </p>
          )}
          <a href={apiUrl("/api/v1/auth/github?mode=link")} className="mt-4 inline-flex h-10 items-center gap-2 rounded-lg border border-line px-4 text-sm font-medium transition-colors hover:bg-hover">
            <GithubIcon className="size-4" /> {data?.github.account_connected ? "Reconnect GitHub" : "Connect GitHub"}
          </a>
        </section>

        {!data ? (
          !error && (
            <div className="flex items-center gap-3 text-sm text-muted">
              <Spinner className="text-fix" /> Loading workspace settings…
            </div>
          )
        ) : (
          <>
            <AiKeySection orgId={org.id} data={data} admin={admin} onSaved={load} />
            <BrandingSection orgId={org.id} data={data} admin={admin} onSaved={load} />
          </>
        )}
      </div>
    </main>
  );
}

function AiKeySection({ orgId, data, admin, onSaved }: { orgId: string; data: OrgSettings; admin: boolean; onSaved: () => Promise<void> }) {
  const id = useId();
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    const k = key.trim();
    if (!k.startsWith("sk-ant-")) {
      setError("Claude API keys start with sk-ant-.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api(`/api/v1/orgs/${orgId}/ai-key`, { method: "PUT", body: { api_key: k } });
      setKey("");
      setSaved(true);
      await onSaved();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    setError(null);
    try {
      await api(`/api/v1/orgs/${orgId}/ai-key`, { method: "DELETE" });
      setSaved(false);
      await onSaved();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  };

  const source = data.ai.org_key ? "Your workspace key" : data.ai.server_key ? "The ShipGate server key" : null;

  return (
    <section className="rounded-2xl border border-line bg-surface p-5">
      <div className="flex items-center gap-2">
        <KeyRound className="size-5 text-fix" />
        <h2 className="font-semibold">Claude API key (bring your own)</h2>
      </div>
      <p className="mt-2 text-sm text-muted">
        AI fixes use <span className="font-mono text-fg">{data.ai.model}</span>.{" "}
        {source ? (
          <>
            <span className="text-fg">{source}</span> is used now.
          </>
        ) : (
          "No key is set, so AI fixes are off until you add one."
        )}{" "}
        Your key is encrypted at rest and never shown again.
      </p>
      {admin ? (
        <form onSubmit={save} className="mt-4 space-y-3" noValidate>
          <div>
            <label htmlFor={id} className="mb-1.5 block text-sm font-medium">
              {data.ai.org_key ? "Replace API key" : "API key"}
            </label>
            <input
              id={id}
              type="password"
              value={key}
              onChange={(e) => {
                setKey(e.target.value);
                setError(null);
                setSaved(false);
              }}
              autoComplete="off"
              spellCheck={false}
              placeholder="sk-ant-…"
              aria-invalid={!!error}
              className={cn(FIELD, "font-mono", error && "border-crit/70")}
            />
          </div>
          {error && (
            <p className="text-sm text-crit" role="alert">
              {error}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" variant="fix" disabled={busy || key.trim().length === 0}>
              {busy ? <Spinner /> : <KeyRound className="size-4" />} Save API key
            </Button>
            {data.ai.org_key && (
              <Button onClick={() => void remove()} disabled={busy}>
                <Trash2 className="size-4" /> Remove workspace key
              </Button>
            )}
            {saved && (
              <span className="inline-flex items-center gap-1.5 text-sm text-pass">
                <CheckCircle2 className="size-4" /> Saved
              </span>
            )}
          </div>
        </form>
      ) : (
        <p className="mt-4 text-sm text-faint">Only workspace owners and admins can change the API key.</p>
      )}
    </section>
  );
}

function BrandingSection({ orgId, data, admin, onSaved }: { orgId: string; data: OrgSettings; admin: boolean; onSaved: () => Promise<void> }) {
  const nameId = useId();
  const logoId = useId();
  const [name, setName] = useState(data.settings.agency_brand_name ?? "");
  const [logo, setLogo] = useState(data.settings.agency_logo_url ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    const l = logo.trim();
    if (l && !l.startsWith("https://")) {
      setError("The logo must be an https:// link to a PNG image.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api(`/api/v1/orgs/${orgId}/branding`, {
        method: "PUT",
        body: { brand_name: name.trim() || null, logo_url: l || null },
      });
      setSaved(true);
      await onSaved();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="rounded-2xl border border-line bg-surface p-5">
      <div className="flex items-center gap-2">
        <Palette className="size-5 text-fix" />
        <h2 className="font-semibold">White-label certificates</h2>
        {data.branding_active && (
          <span className="ml-auto rounded-full bg-pass/15 px-2.5 py-0.5 text-xs font-medium text-pass ring-1 ring-inset ring-pass/30">Active</span>
        )}
      </div>
      <p className="mt-2 text-sm text-muted">
        Put your agency&apos;s name and logo on the PDF Pre-Flight Security Certificates you hand to clients.{" "}
        {data.settings.plan_tier === "agency" ? "" : "Branding is applied on the Agency plan; you can save it now."}
      </p>
      {admin ? (
        <form onSubmit={save} className="mt-4 space-y-3" noValidate>
          <div>
            <label htmlFor={nameId} className="mb-1.5 block text-sm font-medium">
              Agency name
            </label>
            <input
              id={nameId}
              value={name}
              maxLength={120}
              onChange={(e) => {
                setName(e.target.value);
                setSaved(false);
              }}
              className={FIELD}
            />
          </div>
          <div>
            <label htmlFor={logoId} className="mb-1.5 block text-sm font-medium">
              Logo URL <span className="font-normal text-faint">(https, PNG, up to 512 KB)</span>
            </label>
            <input
              id={logoId}
              type="url"
              value={logo}
              onChange={(e) => {
                setLogo(e.target.value);
                setError(null);
                setSaved(false);
              }}
              placeholder="https://example.com/logo.png"
              aria-invalid={!!error}
              className={cn(FIELD, error && "border-crit/70")}
            />
          </div>
          {error && (
            <p className="text-sm text-crit" role="alert">
              {error}
            </p>
          )}
          <div className="flex items-center gap-2">
            <Button type="submit" variant="fix" disabled={busy}>
              {busy ? <Spinner /> : <Palette className="size-4" />} Save branding
            </Button>
            {saved && (
              <span className="inline-flex items-center gap-1.5 text-sm text-pass">
                <CheckCircle2 className="size-4" /> Saved
              </span>
            )}
          </div>
        </form>
      ) : (
        <p className="mt-4 text-sm text-faint">Only workspace owners and admins can change branding.</p>
      )}
    </section>
  );
}

export default function SettingsPage() {
  return (
    <Suspense>
      <SettingsView />
    </Suspense>
  );
}
