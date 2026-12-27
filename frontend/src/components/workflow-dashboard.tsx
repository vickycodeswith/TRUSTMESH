"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useAuth } from "@/components/auth-context";
import {
  DisconnectedState,
  formatJSON,
  formatShortId,
  NoticeBox,
  StatusBadge,
} from "@/components/ui-badges";
import type { WorkflowDetail, WorkflowRecord } from "@/lib/types";

export function WorkflowDashboard() {
  const { connected, org, apiFetch } = useAuth();

  const [workflows, setWorkflows] = useState<WorkflowRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<WorkflowDetail | null>(null);

  const [title, setTitle] = useState("Reliability Risk Brief");
  const [prompt, setPrompt] = useState(
    "Analyze latency, retry storms, authorization isolation, and artifact integrity risks."
  );
  const [minTrust, setMinTrust] = useState("0.45");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  const loadWorkflows = useCallback(async () => {
    if (!connected) return;
    setLoading(true);
    try {
      const data = await apiFetch<{ workflows: WorkflowRecord[] }>(
        "/tm/v1/workflows"
      );
      const list = data.workflows ?? [];
      setWorkflows(list);
      setSelectedId((prev) => prev ?? (list.length > 0 ? list[0].id : null));
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load workflows");
    } finally {
      setLoading(false);
    }
  }, [connected, apiFetch]);

  const loadDetail = useCallback(
    async (id: string) => {
      if (!connected) return;
      try {
        const data = await apiFetch<WorkflowDetail>(
          `/tm/v1/workflows/${encodeURIComponent(id)}`
        );
        setDetail(data);
      } catch (e: unknown) {
        setError(
          e instanceof Error ? e.message : "Failed to load workflow detail"
        );
      }
    },
    [connected, apiFetch]
  );

  useEffect(() => {
    if (!connected) return;
    void loadWorkflows();
  }, [connected, loadWorkflows]);

  useEffect(() => {
    if (!connected || !selectedId) return;
    void loadDetail(selectedId);
    const id = setInterval(() => {
      void loadDetail(selectedId);
      void loadWorkflows();
    }, 2000);
    return () => clearInterval(id);
  }, [connected, selectedId, loadDetail, loadWorkflows]);

  async function handleCreateWorkflow(e: React.FormEvent) {
    e.preventDefault();
    if (!connected) return;
    setActionBusy(true);
    setError(null);
    try {
      const created = await apiFetch<WorkflowDetail>("/tm/v1/workflows", {
        method: "POST",
        body: JSON.stringify({
          title: title.trim(),
          prompt: prompt.trim(),
          corpusId: "incident-pack-01",
          minTrust: Number(minTrust) || 0.45,
          maxRetries: 2,
        }),
      });
      setSelectedId(created.workflow.id);
      setDetail(created);
      await loadWorkflows();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to start workflow");
    } finally {
      setActionBusy(false);
    }
  }

  async function controlWorkflow(action: "pause" | "resume" | "cancel") {
    if (!connected || !detail) return;
    setActionBusy(true);
    setError(null);
    try {
      const updated = await apiFetch<WorkflowDetail>(
        `/tm/v1/workflows/${encodeURIComponent(detail.workflow.id)}/${action}`,
        { method: "POST" }
      );
      setDetail(updated);
      await loadWorkflows();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : `Failed to ${action} workflow`);
    } finally {
      setActionBusy(false);
    }
  }

  if (!connected) {
    return <DisconnectedState section="Multi-Agent Workflows" />;
  }

  return (
    <div className="space-y-6">
      {error && <NoticeBox tone="error" message={error} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-4">
          {org?.role !== "demo" ? (
            <form
              onSubmit={(e) => void handleCreateWorkflow(e)}
              className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/45 p-4"
            >
              <h2 className="text-sm font-semibold text-white">
                Start 3-Agent Workflow
              </h2>
              <div>
                <label className="block text-[11px] text-slate-400">Title</label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  required
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400">Prompt</label>
                <textarea
                  rows={3}
                  value={prompt}
                  onChange={(e) => setPrompt(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  required
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400">
                  Minimum Trust (0.0 – 1.0)
                </label>
                <input
                  value={minTrust}
                  onChange={(e) => setMinTrust(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white"
                />
              </div>
              <button
                type="submit"
                disabled={actionBusy}
                className="w-full rounded bg-sky-600 px-3 py-2 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
              >
                {actionBusy
                  ? "Working..."
                  : "Run Researcher → Writer → Verifier"}
              </button>
              <p className="text-[10px] text-slate-500">
                Uses deterministic offline corpus <code className="font-mono">incident-pack-01</code>. Live updates poll every 2s.
              </p>
            </form>
          ) : (
            <NoticeBox
              tone="warn"
              message="Demo role is read-only. You can inspect existing workflows below."
            />
          )}

          <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">
                Workflows ({workflows.length})
              </h2>
              {loading && (
                <span className="text-[10px] text-slate-500">Syncing…</span>
              )}
            </div>
            {workflows.length === 0 ? (
              <p className="text-xs text-slate-500">
                No persisted workflows yet.
              </p>
            ) : (
              <ul className="max-h-96 space-y-2 overflow-auto">
                {workflows.map((wf) => (
                  <li key={wf.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(wf.id)}
                      className={`w-full rounded border p-2.5 text-left transition ${
                        selectedId === wf.id
                          ? "border-sky-500/60 bg-slate-800/80"
                          : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-medium text-slate-100">
                          {wf.title}
                        </span>
                        <StatusBadge label={wf.state} />
                      </div>
                      <p className="mt-1 truncate font-mono text-[10px] text-slate-500">
                        {wf.id}
                      </p>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>

        <div className="space-y-4 lg:col-span-8">
          {!detail ? (
            <div className="rounded-lg border border-dashed border-slate-800 p-8 text-center text-xs text-slate-500">
              Select or launch a workflow to inspect its live Researcher → Writer → Verifier pipeline, receipts, and verdicts.
            </div>
          ) : (
            <>
              {/* Header & Human Controls */}
              <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-base font-semibold text-white">
                        {detail.workflow.title}
                      </h2>
                      <StatusBadge label={detail.workflow.state} />
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-slate-500">
                      {detail.workflow.id} · corpus: {detail.workflow.corpusId} · minTrust:{" "}
                      {detail.workflow.minTrust}
                    </p>
                    <p className="mt-2 text-xs text-slate-300">
                      {detail.workflow.prompt}
                    </p>
                  </div>
                  {org?.role !== "demo" && (
                    <div className="flex gap-2">
                      {(detail.workflow.state === "RUNNING" ||
                        detail.workflow.state === "PENDING") && (
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() => void controlWorkflow("pause")}
                          className="rounded border border-amber-500/40 bg-amber-950/30 px-3 py-1 text-xs text-amber-200 hover:bg-amber-900/40 disabled:opacity-50"
                        >
                          Pause
                        </button>
                      )}
                      {detail.workflow.state === "PAUSED" && (
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() => void controlWorkflow("resume")}
                          className="rounded border border-emerald-500/40 bg-emerald-950/30 px-3 py-1 text-xs text-emerald-200 hover:bg-emerald-900/40 disabled:opacity-50"
                        >
                          Resume
                        </button>
                      )}
                      {!["COMPLETED", "FAILED", "CANCELED"].includes(
                        detail.workflow.state
                      ) && (
                        <button
                          type="button"
                          disabled={actionBusy}
                          onClick={() => void controlWorkflow("cancel")}
                          className="rounded border border-rose-500/40 bg-rose-950/30 px-3 py-1 text-xs text-rose-200 hover:bg-rose-900/40 disabled:opacity-50"
                        >
                          Cancel
                        </button>
                      )}
                    </div>
                  )}
                </div>
                {detail.workflow.errorMessage && (
                  <p className="mt-3 rounded bg-rose-950/40 px-3 py-2 text-xs text-rose-200">
                    {detail.workflow.errorMessage}
                  </p>
                )}
              </section>

              {/* Visual DAG: research -> write -> verify */}
              <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
                <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Collaboration Pipeline (Research → Write → Verify)
                </h3>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                  {detail.subtasks.map((st, idx) => (
                    <div
                      key={st.id}
                      className={`relative rounded-lg border p-3 ${
                        st.state === "COMPLETED"
                          ? "border-emerald-500/40 bg-emerald-950/15"
                          : st.state === "FAILED" || st.state === "CANCELED"
                            ? "border-rose-500/40 bg-rose-950/15"
                            : st.state === "RUNNING" || st.state === "RETRYING"
                              ? "border-sky-500/50 bg-sky-950/15"
                              : "border-slate-800 bg-slate-950/60"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-200">
                          {st.stepOrder}. {st.stepKey}
                        </span>
                        <StatusBadge label={st.state} />
                      </div>
                      <p className="mt-1 font-mono text-[10px] text-slate-500">
                        cap: {st.requiredCapability} · tries {st.attemptCount}/{st.maxAttempts}
                      </p>
                      <div className="mt-2 space-y-1 text-[10px] text-slate-300">
                        <p>
                          Agent:{" "}
                          {st.assignedAgentId ? (
                            <Link
                              href={`/agents/${encodeURIComponent(st.assignedAgentId)}`}
                              className="font-mono text-sky-300 hover:underline"
                            >
                              {formatShortId(st.assignedAgentId, 12)}
                            </Link>
                          ) : (
                            <span className="text-slate-500">unassigned</span>
                          )}
                        </p>
                        <p>
                          Task:{" "}
                          <span className="font-mono text-slate-400">
                            {formatShortId(st.a2aTaskId, 12)}
                          </span>
                        </p>
                        <p>
                          Receipt:{" "}
                          <span className="font-mono text-slate-400">
                            {formatShortId(st.receiptId, 12)}
                          </span>
                        </p>
                        {st.verdict && (
                          <div className="pt-1">
                            <StatusBadge label={st.verdict} />
                          </div>
                        )}
                      </div>
                      {st.selectionReason && (
                        <p className="mt-2 border-t border-slate-800/70 pt-1.5 text-[10px] text-sky-300/90">
                          {st.selectionReason}
                        </p>
                      )}
                      {st.errorMessage && (
                        <p className="mt-1.5 text-[10px] text-rose-300">
                          {st.errorMessage}
                        </p>
                      )}
                      {idx < detail.subtasks.length - 1 && (
                        <span className="pointer-events-none absolute -right-2.5 top-1/2 hidden -translate-y-1/2 text-slate-500 md:inline">
                          →
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              </section>

              {detail.workflow.finalResultJson && (
                <section className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-4">
                  <h3 className="mb-2 text-sm font-semibold text-emerald-300">
                    Verified Final Artifact
                  </h3>
                  <pre className="max-h-72 overflow-auto rounded bg-slate-950 p-3 font-mono text-[10px] text-slate-200">
                    {formatJSON(detail.workflow.finalResultJson)}
                  </pre>
                </section>
              )}

              <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
                <h3 className="mb-2 text-sm font-semibold text-white">
                  Execution Events ({detail.events.length})
                </h3>
                <ul className="max-h-64 space-y-1.5 overflow-auto text-[11px]">
                  {detail.events.map((ev) => (
                    <li
                      key={ev.id}
                      className="flex gap-2 border-b border-slate-800/60 pb-1.5"
                    >
                      <span className="shrink-0 font-mono text-[10px] text-sky-300">
                        {ev.eventType}
                      </span>
                      <span className="text-slate-300">{ev.summary}</span>
                    </li>
                  ))}
                </ul>
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
