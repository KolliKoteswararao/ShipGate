"use client";

import { Command } from "cmdk";
import { setNonce } from "get-nonce";
import { BadgeCheck, CornerDownLeft, FolderGit2, Home, LayoutDashboard, LogIn, LogOut, Moon, Radar, Search, UserPlus } from "lucide-react";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { api, apiUrl } from "@/lib/api";
import { FOCUS_SCAN_EVENT, OPEN_PALETTE_EVENT, usePaletteCommands } from "@/lib/commands";
import { useSession } from "@/lib/session";
import type { ProjectSummary } from "@/lib/types";

/** Global Cmd+K / Ctrl+K quick switcher. */
export function CommandPalette() {
  const [open, setOpen] = useState(false);
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const router = useRouter();
  const pathname = usePathname();
  const { me, org, signOut } = useSession();
  const pageCommands = usePaletteCommands();

  // The dialog's scroll lock injects a <style> element; give it this
  // response's CSP nonce (read from a nonced script, as the DOM hides it).
  useEffect(() => {
    const nonce = document.querySelector<HTMLScriptElement>("script[nonce]")?.nonce;
    if (nonce) setNonce(nonce);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((o) => !o);
      }
    };
    const onOpen = () => setOpen(true);
    window.addEventListener("keydown", onKey);
    window.addEventListener(OPEN_PALETTE_EVENT, onOpen);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener(OPEN_PALETTE_EVENT, onOpen);
    };
  }, []);

  // Projects for "switch project" / "copy badge", fetched when opened.
  useEffect(() => {
    if (!open || !me || !org) return;
    api<{ projects: ProjectSummary[] }>(`/api/v1/orgs/${org.id}/projects`)
      .then((r) => setProjects(r.projects))
      .catch(() => setProjects([]));
  }, [open, me, org]);

  const run = useCallback((fn: () => void) => {
    setOpen(false);
    fn();
  }, []);

  const newScan = () => {
    if (pathname !== "/") router.push("/");
    setTimeout(() => window.dispatchEvent(new Event(FOCUS_SCAN_EVENT)), pathname === "/" ? 0 : 350);
  };

  const toggleTheme = () => {
    const light = !document.documentElement.classList.contains("light");
    document.documentElement.classList.toggle("light", light);
    try {
      localStorage.setItem("sg-theme", light ? "light" : "dark");
    } catch {
      /* storage blocked */
    }
  };

  const groups = new Map<string, typeof pageCommands>();
  for (const c of pageCommands) groups.set(c.group, [...(groups.get(c.group) ?? []), c]);

  return (
    <Command.Dialog
      open={open}
      onOpenChange={setOpen}
      label="Command palette"
      className="fixed left-1/2 top-[14vh] z-[60] w-[min(640px,calc(100vw-2rem))] -translate-x-1/2 overflow-hidden rounded-2xl border border-line bg-surface shadow-2xl"
      overlayClassName="fixed inset-0 z-[55] bg-black/50 backdrop-blur-[2px]"
    >
      <div className="flex items-center gap-3 border-b border-line px-4">
        <Search className="size-4 text-faint" />
        <Command.Input placeholder="Type a command or search…" className="h-12 w-full bg-transparent text-sm outline-none placeholder:text-faint" />
      </div>
      <Command.List className="max-h-[min(420px,60vh)] overflow-y-auto p-2">
        <Command.Empty className="px-3 py-8 text-center text-sm text-muted">No matching commands.</Command.Empty>

        {[...groups.entries()].map(([group, cmds]) => (
          <Command.Group key={group} heading={group} className="mb-1 [&_[cmdk-group-heading]]:px-3 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-faint">
            {cmds.map((c) => (
              <Item key={c.id} value={`${c.label} ${c.keywords?.join(" ") ?? ""}`} onSelect={() => run(c.run)} icon={<Radar className="size-4" />} hint={c.hint}>
                {c.label}
              </Item>
            ))}
          </Command.Group>
        ))}

        <Command.Group heading="Actions" className="mb-1 [&_[cmdk-group-heading]]:px-3 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-faint">
          <Item value="new scan run pre-flight" onSelect={() => run(newScan)} icon={<Radar className="size-4" />}>Run a new pre-flight scan</Item>
          <Item value="toggle theme dark light mode" onSelect={() => run(toggleTheme)} icon={<Moon className="size-4" />}>Toggle light / dark mode</Item>
        </Command.Group>

        {projects.length > 0 && (
          <Command.Group heading="Projects" className="mb-1 [&_[cmdk-group-heading]]:px-3 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-faint">
            {projects.map((p) => (
              <Item key={p.id} value={`switch project ${p.name} ${p.slug}`} onSelect={() => run(() => router.push(`/projects/${p.id}?org=${org?.id}`))} icon={<FolderGit2 className="size-4" />} hint={p.latest_grade ?? undefined}>
                Go to {p.name}
              </Item>
            ))}
            {projects.map((p) => (
              <Item
                key={`badge-${p.id}`}
                value={`copy badge markdown ${p.name} ${p.slug}`}
                onSelect={() => run(() => void navigator.clipboard.writeText(`[![ShipGate verified: ${p.name.replace(/[[\]]/g, "")}](${apiUrl(`/api/v1/badge/${p.slug}.svg`)})](${window.location.origin})`))}
                icon={<BadgeCheck className="size-4" />}
              >
                Copy badge for {p.name}
              </Item>
            ))}
          </Command.Group>
        )}

        <Command.Group heading="Navigate" className="[&_[cmdk-group-heading]]:px-3 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-faint">
          <Item value="home landing" onSelect={() => run(() => router.push("/"))} icon={<Home className="size-4" />}>Home</Item>
          {me ? (
            <>
              <Item value="dashboard projects" onSelect={() => run(() => router.push("/dashboard"))} icon={<LayoutDashboard className="size-4" />}>Dashboard</Item>
              <Item value="sign out log out" onSelect={() => run(() => void signOut().then(() => router.push("/")))} icon={<LogOut className="size-4" />}>Sign out</Item>
            </>
          ) : (
            <>
              <Item value="sign in log in" onSelect={() => run(() => router.push("/auth/signin"))} icon={<LogIn className="size-4" />}>Sign in</Item>
              <Item value="sign up create account register" onSelect={() => run(() => router.push("/auth/signup"))} icon={<UserPlus className="size-4" />}>Create account</Item>
            </>
          )}
        </Command.Group>
      </Command.List>
      <div className="flex items-center justify-between border-t border-line px-4 py-2 text-[11px] text-faint">
        <span>↑↓ to navigate</span>
        <span className="flex items-center gap-1"><CornerDownLeft className="size-3" /> to select · esc to close</span>
      </div>
    </Command.Dialog>
  );
}

function Item({ value, onSelect, icon, hint, children }: { value: string; onSelect: () => void; icon: React.ReactNode; hint?: string; children: React.ReactNode }) {
  return (
    <Command.Item
      value={value}
      onSelect={onSelect}
      className="flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2 text-sm text-muted data-[selected=true]:bg-hover data-[selected=true]:text-fg"
    >
      <span className="text-faint">{icon}</span>
      <span className="flex-1 truncate">{children}</span>
      {hint && <span className="font-mono text-[11px] text-faint">{hint}</span>}
    </Command.Item>
  );
}
