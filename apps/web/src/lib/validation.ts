import { z } from "zod";

// Client-side mirrors of the API's validator rules. The API re-validates
// everything; these exist so people see mistakes before a round trip.

const REPO_PART = /^[A-Za-z0-9_.-]{1,100}$/;

/** Accepts `owner/name`, `github.com/owner/name` or a full GitHub URL. */
export function normalizeRepo(raw: string): string | null {
  let s = raw.trim().replace(/\.git$/i, "").replace(/\/+$/, "");
  s = s.replace(/^https?:\/\/(www\.)?github\.com\//i, "").replace(/^github\.com\//i, "");
  const parts = s.split("/");
  if (parts.length !== 2) return null;
  const [owner, name] = parts as [string, string];
  if (!REPO_PART.test(owner) || !REPO_PART.test(name)) return null;
  if ([owner, name].some((p) => p === "." || p === "..")) return null;
  return `${owner}/${name}`;
}

/** Public http(s) URL (the API resolves DNS and blocks private ranges). */
export function normalizeUrl(raw: string): string | null {
  const s = raw.trim();
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `https://${s}`;
  let u: URL;
  try {
    u = new URL(withScheme);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  if (!u.hostname.includes(".") && u.hostname !== "localhost") return null;
  if (u.username || u.password) return null;
  if (u.href.length > 2048) return null;
  return u.href;
}

export const emailSchema = z.string().trim().min(3, "Enter your email").max(254).email("Enter a valid email");

/** Same rules as apps/api/src/password.rs::check_strength. */
export const passwordSchema = z
  .string()
  .min(12, "At least 12 characters")
  .max(128, "At most 128 characters")
  .refine(
    (p) => [/\p{Ll}/u, /\p{Lu}/u, /[0-9]/, /[^\p{L}\p{N}]/u].filter((r) => r.test(p)).length >= 3,
    "Mix at least three of: lowercase, uppercase, digits, symbols",
  )
  .refine((p) => new Set(p).size >= 6, "Too repetitive");

export const signUpSchema = z.object({
  name: z.string().trim().max(120).optional(),
  email: emailSchema,
  password: passwordSchema,
});

export const signInSchema = z.object({
  email: emailSchema,
  password: z.string().min(1, "Enter your password").max(128),
});

export const projectSchema = z.object({
  name: z.string().trim().min(1, "Name your project").max(120),
  repo_full_name: z
    .string()
    .trim()
    .optional()
    .transform((v, ctx) => {
      if (!v) return undefined;
      const r = normalizeRepo(v);
      if (!r) ctx.addIssue({ code: "custom", message: "Use owner/name, e.g. vercel/next.js" });
      return r ?? undefined;
    }),
  staging_url: z
    .string()
    .trim()
    .optional()
    .transform((v, ctx) => {
      if (!v) return undefined;
      const u = normalizeUrl(v);
      if (!u) ctx.addIssue({ code: "custom", message: "Use a public http(s) URL" });
      return u ?? undefined;
    }),
});

/** First message per field, for inline form errors. */
export function fieldErrors(err: z.ZodError): Record<string, string> {
  const out: Record<string, string> = {};
  for (const issue of err.issues) {
    const k = String(issue.path[0] ?? "form");
    out[k] ??= issue.message;
  }
  return out;
}

/** Only same-site relative paths may be used as post-login destinations. */
export function safeNext(next: string | null | undefined, fallback = "/dashboard"): string {
  if (!next || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return fallback;
  return next;
}
