import { HealthStatus } from "@/components/health-status";

const foundationItems = [
  { label: "Protocol Target", value: "Canonical A2A v1.0.1 (GET SubscribeToTask)" },
  { label: "Backend Runtime", value: "Go (CGO_ENABLED=0)" },
  { label: "Storage Engine", value: "SQLite (modernc.org/sqlite, WAL)" },
  { label: "Task Execution", value: "Deterministic local corpus (LLM disabled)" },
];

export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-4xl flex-col justify-center px-6 py-16">
      <div className="mb-8">
        <span className="inline-flex items-center rounded-full border border-sky-500/30 bg-sky-950/40 px-3 py-1 text-xs font-medium text-sky-300">
          Milestone M0 · Development Foundation
        </span>
        <h1 className="mt-4 text-3xl font-semibold tracking-tight text-white sm:text-4xl">
          TRUSTMESH
        </h1>
        <p className="mt-2 max-w-2xl text-sm text-slate-400 sm:text-base">
          Verifiable multi-agent trust network foundation. Identity, registry,
          canonical A2A v1.0.1 routing, reputation, and demo attack controls
          begin in Milestone M1+.
        </p>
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
