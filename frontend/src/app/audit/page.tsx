"use client";

import { useCallback, useEffect, useState } from "react";
import { useAuth } from "@/components/auth-context";
import {
  DisconnectedState,
  formatJSON,
  formatShortId,
  formatTimestamp,
  NoticeBox,
  StatusBadge,
} from "@/components/ui-badges";
import type {
  AuditEvent,
  ReceiptBundle,
  SecurityEvent,
  TaskEventRecord,
  TaskRecord,
} from "@/lib/types";

type TabKey = "security" | "audit" | "tasks";

export default function AuditPage() {
  const { connected, org, apiFetch } = useAuth();
  const [tab, setTab] = useState<TabKey>("security");
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [tasks, setTasks] = useState<TaskRecord[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [taskEvents, setTaskEvents] = useState<TaskEventRecord[]>([]);
  const [receiptBundle, setReceiptBundle] = useState<ReceiptBundle | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isGlobalReader = org?.role === "admin" || org?.role === "demo";

  const load = useCallback(async () => {
    if (!connected) return;
    setLoading(true);
    setError(null);
    try {
      const taskRes = await apiFetch<{ tasks: TaskRecord[] }>(
        "/tm/v1/tasks?limit=50"
      );
      setTasks(taskRes.tasks ?? []);

      if (isGlobalReader) {
        const [secRes, audRes] = await Promise.all([
          apiFetch<{ events: SecurityEvent[] }>(
            "/tm/v1/security/events?limit=100"
          ),
          apiFetch<{ events: AuditEvent[] }>("/tm/v1/audit?limit=100"),
        ]);
        setSecurityEvents(secRes.events ?? []);
        setAuditEvents(audRes.events ?? []);
      } else {
        setTab("tasks");
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load activity logs");
    } finally {
      setLoading(false);
    }
  }, [connected, isGlobalReader, apiFetch]);

  useEffect(() => {
    void load();
  }, [load]);

  const inspectTask = useCallback(
    async (taskId: string) => {
      setSelectedTaskId(taskId);
      setTaskEvents([]);
      setReceiptBundle(null);
      try {
        const [evRes, rcRes] = await Promise.all([
          apiFetch<{ events: TaskEventRecord[] }>(
            `/tm/v1/tasks/${encodeURIComponent(taskId)}/events`
          ).catch(() => ({ events: [] })),
          apiFetch<ReceiptBundle>(
            `/tm/v1/tasks/${encodeURIComponent(taskId)}/receipts`
          ).catch(() => null),
        ]);
        setTaskEvents(evRes.events ?? []);
        setReceiptBundle(rcRes);
      } catch {
        // Handled per sub-call above.
      }
    },
    [apiFetch]
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Activity &amp; Audit
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Inspect real security rejections, immutable append-only audit logs,
            and persisted canonical A2A v1.0.1 tasks with execution receipts.
          </p>
        </div>
        {connected && (
          <button
            type="button"
            onClick={() => void load()}
            className="rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        )}
      </div>

      {!connected ? (
        <DisconnectedState section="Activity & Audit logs" />
      ) : (
        <>
          {error && <NoticeBox tone="error" message={error} />}

          <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
            <TabButton
              active={tab === "security"}
              disabled={!isGlobalReader}
              onClick={() => setTab("security")}
              label={`Security Events (${securityEvents.length})`}
            />
            <TabButton
              active={tab === "audit"}
              disabled={!isGlobalReader}
              onClick={() => setTab("audit")}
              label={`Immutable Audit (${auditEvents.length})`}
            />
            <TabButton
              active={tab === "tasks"}
              onClick={() => setTab("tasks")}
              label={`A2A Tasks & Receipts (${tasks.length})`}
            />
          </div>

          {!isGlobalReader && tab !== "tasks" && (
            <NoticeBox
              tone="info"
              message="Global security and audit logs require an admin or read-only demo role. Organization-scoped A2A tasks remain visible."
            />
          )}

          {tab === "security" && isGlobalReader && (
            <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
              {securityEvents.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No security events recorded yet.
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-[11px]">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2 pr-3">Time</th>
                        <th className="py-2 pr-3">Severity</th>
                        <th className="py-2 pr-3">Reason Code</th>
                        <th className="py-2 pr-3">Outcome</th>
                        <th className="py-2 pr-3">Summary</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {securityEvents.map((ev) => (
                        <tr key={ev.id} className="hover:bg-slate-800/30">
                          <td className="whitespace-nowrap py-2 pr-3 font-mono text-slate-500">
                            {formatTimestamp(ev.createdAt)}
                          </td>
                          <td className="py-2 pr-3">
                            <StatusBadge label={ev.severity} />
                          </td>
                          <td className="py-2 pr-3 font-mono text-rose-300">
                            {ev.reasonCode}
                          </td>
                          <td className="py-2 pr-3">
                            <StatusBadge label={ev.outcome} />
                          </td>
                          <td className="py-2 pr-3 text-slate-300">
                            {ev.summary}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}

          {tab === "audit" && isGlobalReader && (
            <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
              {auditEvents.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No audit events recorded yet.
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-[11px]">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2 pr-3">Time</th>
                        <th className="py-2 pr-3">Action</th>
                        <th className="py-2 pr-3">Actor</th>
                        <th className="py-2 pr-3">Target</th>
                        <th className="py-2 pr-3">Outcome</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {auditEvents.map((ev) => (
                        <tr key={ev.id} className="hover:bg-slate-800/30">
                          <td className="whitespace-nowrap py-2 pr-3 font-mono text-slate-500">
                            {formatTimestamp(ev.createdAt)}
                          </td>
                          <td className="py-2 pr-3 font-mono text-sky-300">
                            {ev.action}
                          </td>
                          <td className="py-2 pr-3 font-mono text-slate-300">
                            {ev.actorType}:{formatShortId(ev.actorId, 12)}
                          </td>
                          <td className="py-2 pr-3 font-mono text-slate-400">
                            {ev.targetType}:{formatShortId(ev.targetId, 12)}
                          </td>
                          <td className="py-2 pr-3">
                            <StatusBadge label={ev.outcome} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}

          {tab === "tasks" && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
              <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4 lg:col-span-5">
                <h2 className="mb-3 text-sm font-semibold text-white">
                  Persisted A2A Tasks ({tasks.length})
                </h2>
                {tasks.length === 0 ? (
                  <p className="text-xs text-slate-500">
                    No tasks recorded yet.
                  </p>
                ) : (
                  <ul className="max-h-[32rem] space-y-2 overflow-auto">
                    {tasks.map((t) => (
                      <li key={t.id}>
                        <button
                          type="button"
                          onClick={() => void inspectTask(t.id)}
                          className={`w-full rounded border p-2.5 text-left transition ${
                            selectedTaskId === t.id
                              ? "border-sky-500/60 bg-slate-800/80"
                              : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate font-mono text-[11px] text-slate-100">
                              {formatShortId(t.id, 18)}
                            </span>
                            <StatusBadge label={t.state} />
                          </div>
                          <p className="mt-1 font-mono text-[10px] text-slate-500">
                            {formatShortId(t.callerAgentId, 10)} →{" "}
                            {formatShortId(t.targetAgentId, 10)} ·{" "}
                            {formatTimestamp(t.updatedAt)}
                          </p>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="space-y-4 lg:col-span-7">
                {!selectedTaskId ? (
                  <div className="rounded-lg border border-dashed border-slate-800 p-8 text-center text-xs text-slate-500">
                    Select a persisted A2A task to inspect its immutable receipt,
                    verification checks, and ordered event timeline.
                  </div>
                ) : (
                  <>
                    <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
                      <h3 className="text-sm font-semibold text-white">
                        Execution Receipt &amp; Evidence
                      </h3>
                      {!receiptBundle ? (
                        <p className="mt-2 text-xs text-slate-500">
                          No receipt issued for this task (may be non-terminal).
                        </p>
                      ) : (
                        <div className="mt-2 space-y-2 text-[11px]">
                          <div className="flex items-center gap-2">
                            <StatusBadge label={receiptBundle.receipt.verdict} />
                            <span className="font-mono text-slate-300">
                              {receiptBundle.receipt.id}
                            </span>
                          </div>
                          <dl className="grid grid-cols-1 gap-1 text-slate-400">
                            <div>
                              Receipt Hash:{" "}
                              <span className="break-all font-mono text-slate-200">
                                {receiptBundle.receipt.receiptHash}
                              </span>
                            </div>
                            <div>
                              Output SHA-256:{" "}
                              <span className="break-all font-mono text-slate-300">
                                {receiptBundle.receipt.outputSha256}
                              </span>
                            </div>
                            <div>
                              Hub Key ID:{" "}
                              <span className="font-mono text-emerald-300">
                                {receiptBundle.receipt.hubKeyId}
                              </span>
                            </div>
                          </dl>
                          {receiptBundle.evidence.map((ev) => (
                            <pre
                              key={ev.id}
                              className="max-h-48 overflow-auto rounded bg-slate-950 p-2 font-mono text-[10px] text-slate-300"
                            >
                              {formatJSON(ev.checksJson)}
                            </pre>
                          ))}
                        </div>
                      )}
                    </section>

                    <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
                      <h3 className="mb-2 text-sm font-semibold text-white">
                        Task Event Timeline ({taskEvents.length})
                      </h3>
                      <ul className="max-h-60 space-y-1.5 overflow-auto font-mono text-[10px]">
                        {taskEvents.map((ev) => (
                          <li
                            key={ev.id}
                            className="border-b border-slate-800/60 pb-1 text-slate-300"
                          >
                            <span className="text-slate-500">#{ev.seq}</span>{" "}
                            <span className="text-sky-300">{ev.eventType}</span>{" "}
                            <span className="text-slate-500">
                              {formatTimestamp(ev.createdAt)}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </section>
                  </>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function TabButton({
  active,
  disabled,
  onClick,
  label,
}: {
  active: boolean;
  disabled?: boolean;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
        active
          ? "bg-sky-600 text-white"
          : "border border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800"
      } disabled:cursor-not-allowed disabled:opacity-40`}
    >
      {label}
    </button>
  );
}
