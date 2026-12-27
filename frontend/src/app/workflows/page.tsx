import { WorkflowDashboard } from "@/components/workflow-dashboard";

export default function WorkflowsPage() {
  return (
    <main className="mx-auto max-w-6xl px-6 py-8">
      <div className="mb-6">
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Multi-Agent Orchestration
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Real persisted workflows collaborating across Researcher, Writer, and
          Verifier over signed canonical A2A v1.0.1 tasks. No simulated data.
        </p>
      </div>
      <WorkflowDashboard />
    </main>
  );
}
