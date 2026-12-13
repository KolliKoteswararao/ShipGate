import { PLAN_REQUIRED } from "./billing";

// Typed fetch wrapper for the ShipGate API.
//
// * The API origin is runtime config, rendered by the root layout into
//   <meta name="sg-api-origin">, so images need no rebuild per environment.
// * Session tokens live only in HttpOnly cookies set by the API; the browser
//   sends them with `credentials: "include"`. Nothing is kept in localStorage.
// * A 401 triggers one refresh-token rotation and a single retry.

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly requestId: string | null = null,
    readonly fields: string[] = [],
    readonly retryAfter: number | null = null,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

let cachedOrigin: string | null = null;

export function apiOrigin(): string {
  if (cachedOrigin !== null) return cachedOrigin;
  if (typeof document === "undefined") return "";
  const meta = document.querySelector<HTMLMetaElement>('meta[name="sg-api-origin"]');
  cachedOrigin = (meta?.content ?? "").replace(/\/+$/, "");
  return cachedOrigin;
}

export function apiUrl(path: string): string {
  return `${apiOrigin()}${path}`;
}

type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

interface RequestOptions {
  method?: Method;
  body?: unknown;
  signal?: AbortSignal;
  /** Skip the refresh-and-retry dance (used by the auth endpoints themselves). */
  noRefresh?: boolean;
}

let refreshing: Promise<boolean> | null = null;

/** Rotates the refresh token once, shared by concurrent callers. */
export function refreshSession(): Promise<boolean> {
  refreshing ??= fetch(apiUrl("/api/v1/auth/refresh"), {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  })
    .then((r) => r.ok)
    .catch(() => false)
    .finally(() => {
      refreshing = null;
    });
  return refreshing;
}

async function toError(res: Response): Promise<ApiError> {
  let message = res.statusText || "Request failed";
  let requestId: string | null = res.headers.get("x-request-id");
  let fields: string[] = [];
  try {
    const body = (await res.json()) as { error?: unknown; request_id?: unknown; fields?: unknown };
    if (typeof body.error === "string") message = body.error;
    if (typeof body.request_id === "string") requestId = body.request_id;
    if (Array.isArray(body.fields)) fields = body.fields.filter((f): f is string => typeof f === "string");
  } catch {
    /* non-JSON error body */
  }
  const ra = Number(res.headers.get("retry-after"));
  return new ApiError(res.status, message, requestId, fields, Number.isFinite(ra) && ra > 0 ? ra : null);
}

export async function api<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = opts.method ?? "GET";
  const init: RequestInit = {
    method,
    credentials: "include",
    signal: opts.signal,
    headers: opts.body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    cache: "no-store",
  };
  let res = await fetch(apiUrl(path), init);
  if (res.status === 401 && !opts.noRefresh && (await refreshSession())) {
    res = await fetch(apiUrl(path), init);
  }
  if (!res.ok) throw await toError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

/** A short, user-facing description of any thrown value. */
export function describeError(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 429) {
      return e.retryAfter
        ? `Too many requests. Try again in ${formatWait(e.retryAfter)}.`
        : "Too many requests. Try again shortly.";
    }
    if (e.status === 0 || e.status >= 500) {
      return `Something went wrong on our side${e.requestId ? ` (ref ${e.requestId.slice(0, 8)})` : ""}. Try again.`;
    }
    if (e.status === 402) return PLAN_REQUIRED[e.message] ?? "This needs a paid plan. See the Billing page.";
    if (e.fields.length) return `Check these fields: ${e.fields.join(", ")}.`;
    return e.message;
  }
  if (e instanceof TypeError) return "Can't reach the ShipGate API. Check your connection and try again.";
  return "Something went wrong. Try again.";
}

function formatWait(secs: number): string {
  if (secs < 90) return `${Math.ceil(secs)} seconds`;
  return `${Math.ceil(secs / 60)} minutes`;
}
