import { GuidedDemo } from "@/components/guided-demo";

export default function DemoPage() {
  return (
    <div className="space-y-6">
      <div>
        <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-950/40 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
          10-Step Live Walkthrough · Zero Mocked Outputs
        </span>
        <h1 className="mt-2 text-2xl font-semibold tracking-tight text-white">
          Guided Hackathon Demo
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Runs every step directly against live TRUSTMESH backend APIs, persisted
          A2A v1.0.1 tasks, immutable receipts, and the real M5 attack
          simulator. Failed steps stop honestly with exact error details.
        </p>
      </div>
      <GuidedDemo />
    </div>
  );
}
