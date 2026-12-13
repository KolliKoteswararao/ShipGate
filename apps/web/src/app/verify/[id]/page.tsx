"use client";

import { ShieldAlert, ShieldCheck, ShieldX } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { buttonClass, cn, GradeBadge, Spinner } from "@/components/ui";
import { api, ApiError, describeError } from "@/lib/api";
import { CHECK_BY_KEY } from "@/lib/checks";
import type { CertificateVerify, CheckStatus } from "@/lib/types";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const STATUS_CLS: Record<CheckStatus, string> = {
  pass: "text-pass",
  fail: "text-crit",
  warn: "text-warn",
  skipped: "text-faint",
};

export default function VerifyPage() {
  const params = useParams<{ id: string }>();
  const id = params?.id ?? "";
  const valid = UUID.test(id);
  const [cert, setCert] = useState<CertificateVerify | null>(null);
  const [error, setError] = useState<{ status: number; message: string } | null>(null);

  useEffect(() => {
    if (!valid) return;
    api<CertificateVerify>(`/api/v1/certificates/${id}`)
      .then(setCert)
      .catch((e) => setError({ status: e instanceof ApiError ? e.status : 0, message: describeError(e) }));
  }, [id, valid]);

  if (!valid || error?.status === 404) {
    return (
      <main className="mx-auto grid max-w-lg place-items-center px-4 py-32 text-center">
        <ShieldAlert className="mb-4 size-8 text-faint" />
        <h1 className="text-xl font-semibold">Certificate not found</h1>
        <p className="mt-2 text-sm text-muted">No ShipGate certificate has this ID. Check the link printed at the bottom of the PDF.</p>
        <Link href="/" className={cn(buttonClass("primary"), "mt-6")}>
          Go to ShipGate
        </Link>
      </main>
    );
  }

  if (!cert) {
    return (
      <main className="mx-auto max-w-3xl px-4 py-10 text-sm text-muted">
        {error ? (
          <span className="text-crit">{error.message}</span>
        ) : (
          <span className="flex items-center gap-3">
            <Spinner className="text-fix" /> Checking the signature…
          </span>
        )}
      </main>
    );
  }

  const p = cert.payload;
  return (
    <main className="mx-auto max-w-3xl px-4 py-10 sm:px-6">
      <div
        className={cn(
          "flex items-start gap-4 rounded-2xl border p-5",
          cert.valid ? "border-pass/40 bg-pass/5" : "border-crit/40 bg-crit/5",
        )}
      >
        {cert.valid ? <ShieldCheck className="size-8 shrink-0 text-pass" /> : <ShieldX className="size-8 shrink-0 text-crit" />}
        <div>
          <h1 className="text-xl font-semibold">{cert.valid ? "Genuine ShipGate certificate" : "Signature does not match"}</h1>
          <p className="mt-1 text-sm text-muted">
            {cert.valid
              ? `Issued by ${p.issuer} on ${new Date(cert.issued_at).toLocaleString()}. The ${cert.algorithm} signature matches ShipGate's public key, so the results below are exactly what was certified.`
              : "This record's signature does not verify against ShipGate's public key. Do not rely on it."}
          </p>
        </div>
      </div>

      <section className="mt-6 rounded-2xl border border-line bg-surface p-5">
        <div className="flex flex-wrap items-center gap-3">
          <GradeBadge grade={p.grade} blocked={p.launch_blocked} className="text-base" />
          <span className="font-mono text-sm">{p.score}/100</span>
          <span className={cn("font-mono text-xs font-semibold tracking-wider", p.launch_blocked ? "text-crit" : "text-pass")}>
            {p.launch_blocked ? "LAUNCH BLOCKED" : "CLEARED FOR LAUNCH"}
          </span>
        </div>
        <dl className="mt-4 grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1.5 text-sm">
          {p.project && (
            <>
              <dt className="text-muted">Project</dt>
              <dd>{p.project}</dd>
            </>
          )}
          {p.target_repo && (
            <>
              <dt className="text-muted">Repository</dt>
              <dd className="font-mono">{p.target_repo}</dd>
            </>
          )}
          {p.target_url && (
            <>
              <dt className="text-muted">Live URL</dt>
              <dd className="break-all font-mono">{p.target_url}</dd>
            </>
          )}
          {p.commit_sha && (
            <>
              <dt className="text-muted">Commit</dt>
              <dd className="font-mono">{p.commit_sha}</dd>
            </>
          )}
          <dt className="text-muted">Scan completed</dt>
          <dd>{new Date(p.completed_at).toLocaleString()}</dd>
          <dt className="text-muted">Failing findings</dt>
          <dd>
            {p.critical} critical, {p.high} high, {p.medium} medium, {p.low} low
          </dd>
        </dl>
      </section>

      <section className="mt-6 rounded-2xl border border-line bg-surface p-5">
        <h2 className="font-semibold">19-point audit</h2>
        <ul className="mt-3 grid gap-x-6 gap-y-1.5 text-sm sm:grid-cols-2">
          {p.checks.map((c) => (
            <li key={c.key} className="flex items-center gap-2">
              <span className="w-6 font-mono text-xs text-faint">{String(c.n).padStart(2, "0")}</span>
              <span className="min-w-0 flex-1 truncate">{CHECK_BY_KEY[c.key]?.name ?? c.key}</span>
              <span className={cn("font-mono text-xs font-semibold uppercase", STATUS_CLS[c.status])}>{c.status}</span>
            </li>
          ))}
        </ul>
      </section>

      <section className="mt-6 rounded-2xl border border-line bg-surface p-5">
        <h2 className="font-semibold">Signature</h2>
        <p className="mt-1 text-sm text-muted">
          {cert.algorithm} over the certificate payload (its SHA-256 is shown). Anyone can check it with the public key below.
        </p>
        <dl className="mt-3 grid grid-cols-[7rem_1fr] gap-x-4 gap-y-1.5 break-all font-mono text-xs">
          <dt className="text-muted">certificate</dt>
          <dd>{cert.certificate_id}</dd>
          <dt className="text-muted">sha-256</dt>
          <dd>{cert.payload_sha256}</dd>
          <dt className="text-muted">signature</dt>
          <dd>{cert.signature}</dd>
          <dt className="text-muted">key id</dt>
          <dd>{cert.key_id}</dd>
          <dt className="text-muted">public key</dt>
          <dd>{cert.public_key}</dd>
        </dl>
      </section>
    </main>
  );
}
