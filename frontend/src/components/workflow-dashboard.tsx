"use client";

import { useCallback, useEffect, useState } from "react";
import type { WorkflowDetail, WorkflowRecord } from "@/lib/types";

function stateBadgeClass(state: string): string {
  switch (state) {
    case "COMPLETED":
    case "VERIFIED":
      return "border-emerald-500/40 bg-emerald-950/40 text-emerald-300";
    case "RUNNING":
    case "ASSIGNED":
      return "border-sky-500/40 bg-sky-950/40 text-sky-300";
    case "PAUSED":
    case "RETRYING":
    case "PARTIALLY_VERIFIED":
      return "border-amber-500/40 bg-amber-950/40 text-amber-300";
    case "FAILED":
    case "TAMPERED":
    case "CANCELED":
      return "border-rose-500/40 bg-rose-950/40 text-rose-300";
    default:
      return "border-slate-700 bg-slate-900 text-slate-300";
  }
}

export function WorkflowDashboard() {
  // Held strictly in React memory — never persisted to localStorage or URL params.
  const [apiKey, setApiKey] = useState("");
  const [activeKey, setActiveKey] = useState("");

  const [workflows, setWorkflows] = useState<WorkflowRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<WorkflowDetail | null>(null);

  const [title, setTitle] = useState("Reliability Risk Brief");
  const [prompt, setPrompt] = useState("Analyze latency, retry storms, authorization isolation, and artifact integrity risks.");
  const [minTrust, setMinTrust] = useState("0.45");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  const headers = useCallback((): HeadersInit => {
    return activeKey
      ? { Authorization: `Bearer ${activeKey}`, "Content-Type": "application/json" }
      : { "Content-Type": "application/json" };
  }, [activeKey]);

  const loadWorkflows = useCallback(async () => {
    if (!activeKey) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/tm/v1/workflows", { cache: "no-store", headers: headers() });
      if (!res.ok) {
        const errBody = await res.json().catch(() => null);
        throw new Error(errBody?.error?.message || `HTTP ${res.status}`);
      }
      const data = (await res.json()) as { workflows: WorkflowRecord[] };
      setWorkflows(data.workflows || []);
      if (!selectedId && data.workflows?.length > 0) {
        setSelectedId(data.workflows[0].id);
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load workflows");
    } finally {
      setLoading(false);
    }
  }, [activeKey, headers, selectedId]);

  const loadDetail = useCallback(
    async (id: string) => {
      if (!activeKey) return;
      try {
        const res = await fetch(`/tm/v1/workflows/${encodeURIComponent(id)}`, {
          cache: "no-store",
          headers: headers(),
        });
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const data = (await res.json()) as WorkflowDetail;
        setDetail(data);
      } catch (e: unknown) {
        setError(e instanceof Error ? e.message : "Failed to load workflow detail");
      }
    },
    [activeKey, headers]
  );

  useEffect(() => {
    if (!activeKey) return;
    void loadWorkflows();
  }, [activeKey, loadWorkflows]);

  useEffect(() => {
    if (!activeKey || !selectedId) return;
    void loadDetail(selectedId);
    const id = setInterval(() => {
      void loadDetail(selectedId);
      void loadWorkflows();
    }, 2000);
    return () => clearInterval(id);
  }, [activeKey, selectedId, loadDetail, loadWorkflows]);

  async function handleCreateWorkflow(e: React.FormEvent) {
    e.preventDefault();
    if (!activeKey) return;
    setActionBusy(true);
    setError(null);
    try {
      const res = await fetch("/tm/v1/workflows", {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({
          title: title.trim(),
          prompt: prompt.trim(),
          corpusId: "incident-pack-01",
          minTrust: Number(minTrust) || 0.45,
          maxRetries: 2,
        }),
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(body?.error?.message || `HTTP ${res.status}`);
      }
      const created = body as WorkflowDetail;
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
    if (!activeKey || !detail) return;
    setActionBusy(true);
    setError(null);
    try {
      const res = await fetch(`/tm/v1/workflows/${encodeURIComponent(detail.workflow.id)}/${action}`, {
        method: "POST",
        headers: headers(),
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(body?.error?.message || `HTTP ${res.status}`);
      }
      setDetail(body as WorkflowDetail);
      await loadWorkflows();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : `Failed to ${action} workflow`);
    } finally {
      setActionBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setActiveKey(apiKey.trim());
          }}
          className="flex flex-col gap-3 sm:flex-row sm:items-end"
        >
          <div className="flex-1">
            <label className="block text-xs font-medium text-slate-400">
              Organization Bearer API Key (stored in memory only)
            </label>
            <input
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder="tm_..."
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded bg-slate-800 px-4 py-2 text-xs font-medium text-white hover:bg-slate-700"
          >
            Connect
          </button>
        </form>
      </section>

      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {!activeKey ? (
        <div className="rounded-lg border border-dashed border-slate-800 p-8 text-center text-sm text-slate-400">
          Enter an authenticated organization API key above to inspect real workflows or launch a 3-agent collaboration.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="space-y-6 lg:col-span-4">
            <form onSubmit={handleCreateWorkflow} className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/40 p-4">
              <h2 className="text-sm font-semibold text-white">Start 3-Agent Workflow</h2>
              <div>
                <label className="block text-xs text-slate-400">Title</label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  required
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400">Prompt</label>
                <textarea
                  rows={3}
                  value={prompt}
                  onChange={(e) => setPrompt(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  required
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400">Minimum Trust (0.0 – 1.0)</label>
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
                {actionBusy ? "Working..." : "Run Researcher -> Writer -> Verifier"}
              </button>
            </form>

            <section className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">Workflows</h2>
                {loading && <span className="text-xs text-slate-500">Refreshing...</span>}
              </div>
              {workflows.length === 0 ? (
                <p className="text-xs text-slate-500">No persisted workflows yet.</p>
              ) : (
                <ul className="space-y-2">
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
                          <span className="truncate text-xs font-medium text-slate-100">{wf.title}</span>
                          <span className={`rounded border px-1.5 py-0.5 text-[10px] ${stateBadgeClass(wf.state)}`}>
                            {wf.state}
                          </span>
                        </div>
                        <p className="mt-1 truncate font-mono text-[10px] text-slate-500">{wf.id}</p>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>

          <div className="space-y-4 lg:col-span-8">
            {!detail ? (
              <div className="rounded-lg border border-dashed border-slate-800 p-8 text-center text-sm text-slate-500">
                Select or start a workflow to inspect subtasks, assignments, verdicts, and events.
              </div>
            ) : (
              <>
                <section className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <h2 className="text-base font-semibold text-white">{detail.workflow.title}</h2>
                        <span className={`rounded border px-2 py-0.5 text-xs ${stateBadgeClass(detail.workflow.state)}`}>
                          {detail.workflow.state}
                        </span>
                      </div>
                      <p className="mt-1 font-mono text-xs text-slate-500">
                        {detail.workflow.id} · corpus: {detail.workflow.corpusId} · minTrust: {detail.workflow.minTrust}
                      </p>
                      <p className="mt-2 text-xs text-slate-300">{detail.workflow.prompt}</p>
                    </div>
                    <div className="flex gap-2">
                      {(detail.workflow.state === "RUNNING" || detail.workflow.state === "PENDING") && (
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
                      {!["COMPLETED", "FAILED", "CANCELED"].includes(detail.workflow.state) && (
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
                  </div>
                  {detail.workflow.errorMessage && (
                    <p className="mt-3 rounded bg-rose-950/40 px-3 py-2 text-xs text-rose-200">
                      {detail.workflow.errorMessage}
                    </p>
                  )}
                </section>

                <section className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                  <h3 className="mb-3 text-sm font-semibold text-white">Subtask Pipeline</h3>
                  <div className="space-y-3">
                    {detail.subtasks.map((st) => (
                      <div key={st.id} className="rounded border border-slate-800 bg-slate-950/60 p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-semibold uppercase tracking-wide text-slate-200">
                            {st.stepOrder}. {st.stepKey} ({st.requiredCapability})
                          </span>
                          <div className="flex items-center gap-2">
                            {st.verdict && (
                              <span className={`rounded border px-1.5 py-0.5 text-[10px] ${stateBadgeClass(st.verdict)}`}>
                                {st.verdict}
                              </span>
                            )}
                            <span className={`rounded border px-1.5 py-0.5 text-[10px] ${stateBadgeClass(st.state)}`}>
                              {st.state}
                            </span>
                          </div>
                        </div>
                        <dl className="mt-2 grid grid-cols-1 gap-1 text-[11px] text-slate-400 sm:grid-cols-2">
                          <div>Agent: <span className="font-mono text-slate-200">{st.assignedAgentId || "unassigned"}</span></div>
                          <div>Attempts: <span className="font-mono text-slate-200">{st.attemptCount}/{st.maxAttempts}</span></div>
                          <div>A2A Task: <span className="font-mono text-slate-300">{st.a2aTaskId || "—"}</span></div>
                          <div>Receipt: <span className="font-mono text-slate-300">{st.receiptId || "—"}</span></div>
                        </dl>
                        {st.selectionReason && (
                          <p className="mt-1.5 text-[11px] text-sky-300/90">Selection: {st.selectionReason}</p>
                        )}
                        {st.errorMessage && (
                          <p className="mt-1.5 text-[11px] text-rose-300">Error: {st.errorMessage}</p>
                        )}
                      </div>
                    ))}
                  </div>
                </section>

                {detail.workflow.finalResultJson && (
                  <section className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-4">
                    <h3 className="mb-2 text-sm font-semibold text-emerald-300">Verified Final Result</h3>
                    <pre className="max-h-72 overflow-auto rounded bg-slate-950 p-3 font-mono text-[11px] text-slate-200">
                      {formatJSON(detail.workflow.finalResultJson)}
                    </pre>
                  </section>
                )}

                <section className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                  <h3 className="mb-2 text-sm font-semibold text-white">Execution Events</h3>
                  <ul className="max-h-64 space-y-1.5 overflow-auto text-xs">
                    {detail.events.map((ev) => (
                      <li key={ev.id} className="flex gap-2 border-b border-slate-800/60 pb-1.5">
                        <span className="shrink-0 font-mono text-[10px] text-slate-500">{ev.eventType}</span>
                        <span className="text-slate-300">{ev.summary}</span>
                      </li>
                    ))}
                  </ul>
                </section>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function formatJSON(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}
