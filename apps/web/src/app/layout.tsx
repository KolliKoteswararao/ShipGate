import type { Metadata } from "next";
import { headers } from "next/headers";
import type { ReactNode } from "react";
import { CommandPalette } from "@/components/CommandPalette";
import { SiteHeader } from "@/components/SiteHeader";
import { SessionProvider } from "@/lib/session";
import { GeistSans, JetBrainsMono } from "./fonts";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "ShipGate: pre-flight security for AI-built apps", template: "%s · ShipGate" },
  description: "Ship AI-built apps without leaking your database on Day 1. A 19-point security audit in about a minute.",
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  const h = await headers();
  const nonce = h.get("x-nonce") ?? undefined;
  // Runtime config: where the browser reaches the API (not a secret).
  const apiOrigin = process.env.SHIPGATE_API_ORIGIN ?? "http://localhost:8080";
  return (
    <html lang="en" className={`${GeistSans.variable} ${JetBrainsMono.variable}`} suppressHydrationWarning>
      <head>
        <meta name="sg-api-origin" content={apiOrigin} />
        <script src="/theme-init.js" nonce={nonce} />
      </head>
      <body>
        <SessionProvider>
          <SiteHeader />
          {children}
          <CommandPalette />
        </SessionProvider>
      </body>
    </html>
  );
}
