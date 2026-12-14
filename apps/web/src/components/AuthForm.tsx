"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useId, useState, type FormEvent } from "react";
import { api, apiUrl, describeError } from "@/lib/api";
import { useSession } from "@/lib/session";
import { fieldErrors, safeNext, signInSchema, signUpSchema } from "@/lib/validation";
import { Logo } from "./SiteHeader";
import { Button, cn, Spinner, GithubIcon } from "./ui";

const OAUTH_ERRORS: Record<string, string> = {
  oauth_failed: "GitHub sign-in didn't complete. Try again, or use email and password.",
};

export function AuthForm({ mode }: { mode: "signin" | "signup" }) {
  const router = useRouter();
  const params = useSearchParams();
  const { me, reload } = useSession();
  const next = safeNext(params.get("next"));
  const [values, setValues] = useState({ name: "", email: "", password: "" });
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState<string | null>(OAUTH_ERRORS[params.get("error") ?? ""] ?? null);
  const [busy, setBusy] = useState(false);
  const ids = { name: useId(), email: useId(), password: useId() };

  useEffect(() => {
    if (me) router.replace(next);
  }, [me, next, router]);

  const schema = mode === "signup" ? signUpSchema : signInSchema;

  const validate = (v = values) => {
    const r = schema.safeParse(mode === "signup" ? v : { email: v.email, password: v.password });
    const errs = r.success ? {} : fieldErrors(r.error);
    setErrors(errs);
    return r;
  };

  const update = (k: keyof typeof values, v: string) => {
    const nv = { ...values, [k]: v };
    setValues(nv);
    // Clear an error as soon as the field becomes valid.
    if (errors[k]) validate(nv);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTouched({ name: true, email: true, password: true });
    const r = validate();
    if (!r.success || busy) return;
    setBusy(true);
    setFormError(null);
    try {
      const body =
        mode === "signup"
          ? { email: values.email.trim(), password: values.password, ...(values.name.trim() ? { name: values.name.trim() } : {}) }
          : { email: values.email.trim(), password: values.password };
      await api(`/api/v1/auth/${mode === "signup" ? "register" : "login"}`, { method: "POST", body, noRefresh: true });
      await reload();
      router.replace(next);
    } catch (err) {
      setFormError(describeError(err));
      setBusy(false);
    }
  };

  const fieldCls = (k: string) =>
    cn(
      "h-11 w-full rounded-lg border bg-bg px-3 text-sm outline-none transition-colors placeholder:text-faint focus:border-fix",
      touched[k] && errors[k] ? "border-crit/70" : "border-line",
    );

  return (
    <main className="grid min-h-[calc(100dvh-3.5rem)] place-items-center px-4 py-12">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center text-center">
          <Logo className="mb-6" />
          <h1 className="text-2xl font-semibold tracking-tight">{mode === "signup" ? "Create your account" : "Welcome back"}</h1>
          <p className="mt-1 text-sm text-muted">
            {mode === "signup" ? "Re-verify fixes, track your score and get a verified badge." : "Sign in to your ShipGate workspace."}
          </p>
        </div>

        <a href={apiUrl("/api/v1/auth/github")} className="flex h-11 w-full items-center justify-center gap-2 rounded-lg border border-line bg-surface text-sm font-medium transition-colors hover:bg-hover">
          <GithubIcon className="size-4" /> Continue with GitHub
        </a>

        <div className="my-6 flex items-center gap-3 text-xs text-faint">
          <span className="h-px flex-1 bg-line" /> or with email <span className="h-px flex-1 bg-line" />
        </div>

        <form method="post" onSubmit={submit} noValidate className="space-y-4">
          {mode === "signup" && (
            <div>
              <label htmlFor={ids.name} className="mb-1.5 block text-sm font-medium">
                Name <span className="font-normal text-faint">(optional)</span>
              </label>
              <input
                id={ids.name}
                value={values.name}
                onChange={(e) => update("name", e.target.value)}
                autoComplete="name"
                maxLength={120}
                className={fieldCls("name")}
              />
            </div>
          )}
          <div>
            <label htmlFor={ids.email} className="mb-1.5 block text-sm font-medium">Email</label>
            <input
              id={ids.email}
              type="email"
              value={values.email}
              onChange={(e) => update("email", e.target.value)}
              onBlur={() => {
                setTouched((t) => ({ ...t, email: true }));
                validate();
              }}
              autoComplete="email"
              inputMode="email"
              aria-invalid={!!(touched.email && errors.email)}
              aria-describedby={touched.email && errors.email ? `${ids.email}-err` : undefined}
              className={fieldCls("email")}
              placeholder="you@company.com"
            />
            {touched.email && errors.email && <p id={`${ids.email}-err`} className="mt-1.5 text-xs text-crit">{errors.email}</p>}
          </div>
          <div>
            <label htmlFor={ids.password} className="mb-1.5 block text-sm font-medium">Password</label>
            <input
              id={ids.password}
              type="password"
              value={values.password}
              onChange={(e) => update("password", e.target.value)}
              onBlur={() => {
                setTouched((t) => ({ ...t, password: true }));
                validate();
              }}
              autoComplete={mode === "signup" ? "new-password" : "current-password"}
              aria-invalid={!!(touched.password && errors.password)}
              aria-describedby={`${ids.password}-hint`}
              className={fieldCls("password")}
            />
            <p id={`${ids.password}-hint`} className={cn("mt-1.5 text-xs", touched.password && errors.password ? "text-crit" : "text-faint")}>
              {touched.password && errors.password
                ? errors.password
                : mode === "signup"
                  ? "12+ characters, mixing at least three of lowercase, uppercase, digits and symbols."
                  : " "}
            </p>
          </div>
          {formError && (
            <p className="rounded-lg border border-crit/40 bg-crit/5 px-3 py-2 text-sm text-crit" role="alert">
              {formError}
            </p>
          )}
          <Button type="submit" variant="primary" className="w-full" disabled={busy}>
            {busy && <Spinner />}
            {mode === "signup" ? "Create account" : "Sign in"}
          </Button>
        </form>

        <p className="mt-6 text-center text-sm text-muted">
          {mode === "signup" ? (
            <>
              Already have an account?{" "}
              <Link href={`/auth/signin${next !== "/dashboard" ? `?next=${encodeURIComponent(next)}` : ""}`} className="text-fg underline-offset-4 hover:underline">
                Sign in
              </Link>
            </>
          ) : (
            <>
              New to ShipGate?{" "}
              <Link href={`/auth/signup${next !== "/dashboard" ? `?next=${encodeURIComponent(next)}` : ""}`} className="text-fg underline-offset-4 hover:underline">
                Create an account
              </Link>
            </>
          )}
        </p>
      </div>
    </main>
  );
}
