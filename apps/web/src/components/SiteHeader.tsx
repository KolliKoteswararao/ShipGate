"use client";

import { Command, LogOut, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { openPalette } from "@/lib/commands";
import { useSession } from "@/lib/session";
import { ThemeToggle } from "./ThemeToggle";
import { buttonClass, cn } from "./ui";

export function Logo({ className }: { className?: string }) {
  return (
    <Link href="/" className={cn("flex items-center gap-2 font-semibold tracking-tight", className)}>
      <span className="grid size-7 place-items-center rounded-lg bg-pass/15 text-pass ring-1 ring-inset ring-pass/30">
        <ShieldCheck className="size-4" />
      </span>
      ShipGate
    </Link>
  );
}

export function SiteHeader() {
  const { me, loading, signOut } = useSession();
  const pathname = usePathname();
  const router = useRouter();

  const onSignOut = async () => {
    await signOut();
    router.push("/");
  };

  return (
    <header className="sticky top-0 z-30 border-b border-line/70 bg-bg/80 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-7xl items-center gap-4 px-4 sm:px-6">
        <Logo />
        <nav className="hidden items-center gap-1 text-sm sm:flex">
          {me && (
            <Link
              href="/dashboard"
              className={cn(
                "rounded-lg px-3 py-1.5 transition-colors hover:bg-hover",
                pathname?.startsWith("/dashboard") || pathname?.startsWith("/projects") ? "text-fg" : "text-muted",
              )}
            >
              Dashboard
            </Link>
          )}
          {me && (
            <Link
              href="/settings"
              className={cn(
                "rounded-lg px-3 py-1.5 transition-colors hover:bg-hover",
                pathname?.startsWith("/settings") ? "text-fg" : "text-muted",
              )}
            >
              Settings
            </Link>
          )}
          {me && (
            <Link
              href="/billing"
              className={cn(
                "rounded-lg px-3 py-1.5 transition-colors hover:bg-hover",
                pathname?.startsWith("/billing") ? "text-fg" : "text-muted",
              )}
            >
              Billing
            </Link>
          )}
          <Link href="/#pricing" className="rounded-lg px-3 py-1.5 text-muted transition-colors hover:bg-hover hover:text-fg">
            Pricing
          </Link>
        </nav>
        <div className="ml-auto flex items-center gap-1.5">
          <button
            type="button"
            onClick={openPalette}
            className="hidden h-9 items-center gap-2 rounded-lg border border-line px-2.5 text-xs text-muted transition-colors hover:bg-hover hover:text-fg md:flex"
            aria-label="Open command palette"
          >
            <Command className="size-3.5" />
            <span>Search or jump to…</span>
            <span className="font-mono text-[10px] text-faint">⌘K</span>
          </button>
          <ThemeToggle />
          {!loading && !me && (
            <>
              <Link href="/auth/signin" className={buttonClass("ghost", "sm")}>
                Sign in
              </Link>
              <Link href="/auth/signup" className={cn(buttonClass("primary", "sm"), "hidden sm:inline-flex")}>
                Create account
              </Link>
            </>
          )}
          {me && (
            <div className="flex items-center gap-1.5">
              <span
                className="hidden max-w-40 truncate text-xs text-muted lg:block"
                title={me.user.email}
              >
                {me.user.name ?? me.user.email}
              </span>
              <button
                type="button"
                onClick={onSignOut}
                className="grid size-9 place-items-center rounded-lg text-muted transition-colors hover:bg-hover hover:text-fg"
                aria-label="Sign out"
                title="Sign out"
              >
                <LogOut className="size-4" />
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
