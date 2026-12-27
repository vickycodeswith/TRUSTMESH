import { SecuritySimulator } from "@/components/security-simulator";

export default function SecurityPage() {
  return (
    <main className="mx-auto max-w-6xl px-6 py-8">
      <div className="mb-6">
        <span className="inline-flex items-center rounded-full border border-rose-500/30 bg-rose-950/40 px-2.5 py-0.5 text-[11px] font-medium text-rose-300">
          Local Demo Mode Only · Isolated Test Identities
        </span>
        <h1 className="mt-2 text-2xl font-semibold tracking-tight text-white">
          Security &amp; Attack Simulator
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Executes real attack scenarios against TRUSTMESH&apos;s live identity,
          review, verification, reputation, router, and orchestration services.
          Zero fabricated metrics; immutable receipts and audit records are
          preserved on reset.
        </p>
      </div>
      <SecuritySimulator />
    </main>
  );
}
