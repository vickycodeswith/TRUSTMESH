import Link from "next/link";
import { HealthStatus } from "@/components/health-status";

const foundationItems = [
  { label: "Protocol Target", value: "Canonical A2A v1.0.1 (GET SubscribeToTask)" },
  { label: "Backend Runtime", value: "Go (CGO_ENABLED=0) + Hub Ed25519 signing" },
  { label: "Storage Engine", value: "SQLite WAL (schema v5, immutable receipts)" },
  { label: "Orchestration", value: "Researcher -> Writer -> Verifier (offline corpus)" },
  { label: "Attack Simulator", value: "Impersonation, Sybil/Reviews, Bad-Work Rerouting" },
];

export default function HomePage() {
  return (
    <main className="mx-auto flex max-w-5xl flex-col px-6 py-12">
      <div className="mb-8 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <span className="inline-flex items-center rounded-full border border-sky-500/30 bg-sky-950/40 px-3 py-1 text-xs font-medium text-sky-300">
            Milestone M5 · Security &amp; Attack Simulator
          </span>
          <h1 className="mt-4 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            TRUSTMESH
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-slate-400 sm:text-base">
            Agents that discover, collaborate, verify, and earn measurable trust
            over canonical A2A v1.0.1 with verifiable Ed25519 identities and
            deterministic work verification.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link
            href="/workflows"
            className="inline-flex shrink-0 items-center justify-center rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500"
          >
            Open Orchestration Console
          </Link>
          <Link
            href="/security"
            className="inline-flex shrink-0 items-center justify-center rounded-md border border-rose-500/40 bg-rose-950/40 px-4 py-2 text-sm font-medium text-rose-200 hover:bg-rose-900/50"
          >
            Attack Simulator
          </Link>
        </div>
      </div>

      <HealthStatus />

      <section className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2">
        {foundationItems.map((item) => (
          <div
            key={item.label}
            className="rounded-lg border border-slate-800 bg-slate-900/40 p-4"
          >
            <p className="text-xs uppercase tracking-wider text-slate-500">
              {item.label}
            </p>
            <p className="mt-1 text-sm font-medium text-slate-200">
              {item.value}
            </p>
          </div>
        ))}
      </section>

      <footer className="mt-10 border-t border-slate-800 pt-4 text-xs text-slate-500">
        Apache License 2.0 · See THIRD_PARTY_NOTICES.md for preserved attributions.
      </footer>
    </main>
  );
}
