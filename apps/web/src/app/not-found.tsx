import Link from "next/link";
import { buttonClass } from "@/components/ui";

export default function NotFound() {
  return (
    <main className="mx-auto grid max-w-lg place-items-center px-4 py-32 text-center">
      <p className="font-mono text-sm text-faint">404</p>
      <h1 className="mt-2 text-xl font-semibold">This page doesn't exist</h1>
      <p className="mt-2 text-sm text-muted">Check the address, or start a new pre-flight scan.</p>
      <Link href="/" className={`${buttonClass("primary")} mt-6`}>
        Go to ShipGate
      </Link>
    </main>
  );
}
