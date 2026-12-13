import { NextResponse, type NextRequest } from "next/server";

// Paths that must never be served (secrets, VCS metadata, source maps, dumps).
const DENY = /(^|\/)\.(env|git|svn|hg|DS_Store)|\.(map|sql|bak|old|orig|swp)$|(^|\/)(backup|dump)\.(sql|zip|tar|gz)$/i;

export function middleware(request: NextRequest) {
  if (DENY.test(request.nextUrl.pathname)) {
    return new NextResponse(null, { status: 404 });
  }

  const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64");
  const isDev = process.env.NODE_ENV !== "production";
  const apiOrigin = process.env.SHIPGATE_API_ORIGIN ?? "http://localhost:8080";
  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' 'nonce-${nonce}'`,
    `img-src 'self' data: blob: ${apiOrigin}`.trim(),
    "font-src 'self'",
    `connect-src 'self' ${apiOrigin}`.trim(),
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    ...(isDev ? [] : ["upgrade-insecure-requests"]),
  ].join("; ");

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [{ source: "/((?!_next/static|_next/image|favicon.ico).*)" }],
};
