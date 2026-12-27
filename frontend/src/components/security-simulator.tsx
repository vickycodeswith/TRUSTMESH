"use client";

import { useCallback, useEffect, useState } from "react";
import type {
  AttackKind,
  AttackRun,
  ResetResult,
  SimulatorStatus,
} from "@/lib/types";

interface AttackMeta {
  kind: AttackKind;
  title: string;
  subtitle: string;
  description: string;
  mechanisms: string[];
}

const ATTACK_CATALOG: AttackMeta[] = [
  {
    kind: "impersonation",
    title: "Attack A — Agent Impersonation",
    subtitle: "Identity Spoofing & Replay",
    description:
      "Attempts forged Ed25519 signatures, unknown key IDs, altered request bodies, and replaying a valid signed heartbeat against an active legitimate agent.",
    mechanisms: [
      "Ed25519 signature check",
      "Active key registry lookup",
      "SHA-256 body binding",
      "Durable nonces.db replay guard",
    ],
  },
  {
    kind: "fake-reviews",
    title: "Attack B — Fake Reviews & Sybil",
    subtitle: "Rating Manipulation & Collusion",
    description:
      "Attempts self-review, fabricated receipt reference, duplicate review on the same task, and a collusive same-organization rating alongside a valid cross-org review.",
    mechanisms: [
      "8-gate receipt validation",
      "Self-review & duplicate constraints",
      "Sybil risk scoring & weight damping",
      "Hub-signed receipt binding",
    ],
  },
  {
    kind: "bad-work",
    title: "Attack C — Bad Work After Acceptance",
    subtitle: "Post-Acceptance Tampering & Reroute",
    description:
      "Runs a real 3-agent workflow where the top-ranked researcher accepts the subtask, returns tampered output failing SHA-256 checks, gets quarantined, and reroutes to a backup.",
    mechanisms: [
      "Deterministic SHA-256 verifier",
      "TAMPERED penalty & auto-quarantine",
      "Trust-aware backup rerouting",
      "Independent router quarantine block",
    ],
  },
];

function outcomeBadgeClass(outcome: string): string {
  switch (outcome) {
    case "BLOCKED":
    case "QUARANTINED":
      return "border-rose-500/40 bg-rose-950/40 text-rose-300";
    case "DAMPENED":
    case "FLAGGED":
    case "REROUTED":
      return "border-amber-500/40 bg-amber-950/40 text-amber-300";
    case "PASSED":
    case "VERIFIED":
    case "COMPLETED":
      return "border-emerald-500/40 bg-emerald-950/40 text-emerald-300";
    case "FAILED":
      return "border-rose-500/60 bg-rose-950/60 text-rose-200";
    default:
      return "border-slate-700 bg-slate-900 text-slate-300";
  }
}

function fmtScore(val?: number): string {
  if (typeof val !== "number" || Number.isNaN(val)) return "—";
  return val.toFixed(4);
}

function fmtDelta(before?: number, after?: number): string {
  if (typeof before !== "number" || typeof after !== "number") return "—";
  const d = after - before;
  return `${d >= 0 ? "+" : ""}${d.toFixed(4)}`;
}

export function SecuritySimulator() {
  // Held strictly in React memory — never persisted to localStorage or URL params.
  const [apiKey, setApiKey] = useState("");
  const [activeKey, setActiveKey] = useState("");

  const [status, setStatus] = useState<SimulatorStatus | null>(null);
  const [selectedRun, setSelectedRun] = useState<AttackRun | null>(null);
  const [runningKind, setRunningKind] = useState<AttackKind | null>(null);
  const [resetting, setResetting] = useState(false);
  const [resetResult, setResetResult] = useState<ResetResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const authHeaders = useCallback((): HeadersInit => {
    return activeKey
      ? {
          Authorization: `Bearer ${activeKey}`,
          "Content-Type": "application/json",
        }
      : { "Content-Type": "application/json" };
  }, [activeKey]);

  const loadStatus = useCallback(async () => {
    if (!activeKey) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/tm/v1/demo/status", {
        cache: "no-store",
        headers: authHeaders(),
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(body?.error?.message || `HTTP ${res.status}`);
      }
      const data = body as SimulatorStatus;
      setStatus(data);
      if (data.latestRuns.length > 0 && !selectedRun) {
        setSelectedRun(data.latestRuns[0]);
      }
    } catch (e: unknown) {
      setError(
        e instanceof Error ? e.message : "Failed to load simulator status"
      );
    } finally {
      setLoading(false);
    }
  }, [activeKey, authHeaders, selectedRun]);

  useEffect(() => {
    if (!activeKey) return;
    void loadStatus();
  }, [activeKey, loadStatus]);

  async function runAttack(kind: AttackKind) {
    if (!activeKey || runningKind || resetting) return;
    setRunningKind(kind);
    setResetResult(null);
    setError(null);
    try {
      const res = await fetch(`/tm/v1/demo/attacks/${encodeURIComponent(kind)}`, {
        method: "POST",
        headers: authHeaders(),
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(body?.error?.message || `HTTP ${res.status}`);
      }
      const run = body as AttackRun;
      setSelectedRun(run);
      await loadStatus();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Attack run failed");
    } finally {
      setRunningKind(null);
    }
  }

  async function handleReset() {
    if (!activeKey || runningKind || resetting) return;
    setResetting(true);
    setError(null);
    try {
      const res = await fetch("/tm/v1/demo/reset", {
        method: "POST",
        headers: authHeaders(),
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(body?.error?.message || `HTTP ${res.status}`);
      }
      setResetResult(body as ResetResult);
      setSelectedRun(null);
      await loadStatus();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Simulator reset failed");
    } finally {
      setResetting(false);
    }
  }

  const latestByKind = (kind: AttackKind): AttackRun | undefined =>
    status?.latestRuns.find((r) => r.kind === kind);

  return (
    <div className="space-y-6">
      <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setSelectedRun(null);
            setResetResult(null);
            setActiveKey(apiKey.trim());
          }}
          className="flex flex-col gap-3 sm:flex-row sm:items-end"
        >
          <div className="flex-1">
            <label className="block text-xs font-medium text-slate-400">
              Admin or Read-Only Demo Bearer API Key (stored in memory only)
            </label>
            <input
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder="tm_..."
              className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-rose-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded bg-slate-800 px-4 py-2 text-xs font-medium text-white hover:bg-slate-700"
          >
            Connect
          </button>
          {activeKey && (
            <button
              type="button"
              disabled={Boolean(runningKind) || resetting}
              onClick={() => void handleReset()}
              className="rounded border border-amber-500/40 bg-amber-950/30 px-4 py-2 text-xs font-medium text-amber-200 hover:bg-amber-900/40 disabled:opacity-50"
            >
              {resetting ? "Resetting..." : "Reset Simulator State"}
            </button>
          )}
        </form>
        {status && (
          <div className="mt-3 flex flex-wrap items-center gap-4 text-[11px] text-slate-400">
            <span>
              Simulator:{" "}
              <strong className={status.enabled ? "text-emerald-300" : "text-rose-300"}>
                {status.enabled ? "Enabled (TM_DEMO_MODE=true)" : "Disabled"}
              </strong>
            </span>
            <span>
              Recorded runs: <strong className="font-mono text-slate-200">{status.runCount}</strong>
            </span>
            <span>
              Owned test agents:{" "}
              <strong className="font-mono text-slate-200">{status.ownedAgentCount}</strong>
            </span>
            {loading && <span className="text-slate-500">Syncing...</span>}
          </div>
        )}
      </section>

      {error && (
        <div className="rounded border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {resetResult && (
        <div className="rounded border border-emerald-500/40 bg-emerald-950/25 px-4 py-3 text-xs text-emerald-200">
          <p className="font-medium">{resetResult.message}</p>
          <p className="mt-1 font-mono text-[11px] text-emerald-300/90">
            Revoked agents: {resetResult.revokedAgents?.length ?? 0} · Closed
            ephemeral servers: {resetResult.closedServers} · Immutable records
            preserved: {resetResult.preservedImmutableRecords ? "yes" : "no"}
          </p>
        </div>
      )}

      {!activeKey ? (
        <div className="rounded-lg border border-dashed border-slate-800 p-8 text-center text-sm text-slate-400">
          Enter an authenticated organization admin API key (or read-only demo
          key to view past runs) to launch real attack simulations.
        </div>
      ) : (
        <>
          <section className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {ATTACK_CATALOG.map((atk) => {
              const latest = latestByKind(atk.kind);
              const isRunning = runningKind === atk.kind;
              return (
                <article
                  key={atk.kind}
                  className="flex flex-col justify-between rounded-lg border border-slate-800 bg-slate-900/40 p-4"
                >
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <p className="text-[10px] uppercase tracking-wider text-rose-300/90">
                          {atk.subtitle}
                        </p>
                        <h2 className="mt-1 text-sm font-semibold text-white">
                          {atk.title}
                        </h2>
                      </div>
                      {latest && (
                        <span
                          className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] ${outcomeBadgeClass(latest.status)}`}
                        >
                          {latest.status}
                        </span>
                      )}
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-slate-400">
                      {atk.description}
                    </p>
                    <ul className="mt-3 space-y-1">
                      {atk.mechanisms.map((m) => (
                        <li
                          key={m}
                          className="flex items-center gap-1.5 text-[11px] text-slate-300"
                        >
                          <span className="inline-block h-1.5 w-1.5 rounded-full bg-sky-400/80" />
                          {m}
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="mt-4 space-y-2 border-t border-slate-800/80 pt-3">
                    {latest && (
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                        <span>
                          Rej: <strong className="text-rose-300">{latest.counts.rejected}</strong>{" "}
                          · Acc: <strong className="text-emerald-300">{latest.counts.accepted}</strong>
                          {latest.counts.dampened > 0 && (
                            <>
                              {" "}
                              · Damp:{" "}
                              <strong className="text-amber-300">
                                {latest.counts.dampened}
                              </strong>
                            </>
                          )}
                        </span>
                        <button
                          type="button"
                          onClick={() => setSelectedRun(latest)}
                          className="text-sky-300 hover:underline"
                        >
                          Inspect Run
                        </button>
                      </div>
                    )}
                    <button
                      type="button"
                      disabled={Boolean(runningKind) || resetting}
                      onClick={() => void runAttack(atk.kind)}
                      className="w-full rounded bg-rose-600 px-3 py-2 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-50"
                    >
                      {isRunning
                        ? "Executing live attack..."
                        : latest
                          ? "Repeat Attack"
                          : "Run Attack"}
                    </button>
                  </div>
                </article>
              );
            })}
          </section>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <aside className="rounded-lg border border-slate-800 bg-slate-900/40 p-4 lg:col-span-4">
              <h2 className="mb-3 text-sm font-semibold text-white">
                Recorded Attack Runs
              </h2>
              {!status || status.latestRuns.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No runs recorded yet. Launch any attack card above.
                </p>
              ) : (
                <ul className="space-y-2">
                  {status.latestRuns.map((run) => (
                    <li key={run.id}>
                      <button
                        type="button"
                        onClick={() => setSelectedRun(run)}
                        className={`w-full rounded border p-2.5 text-left transition ${
                          selectedRun?.id === run.id
                            ? "border-rose-500/60 bg-slate-800/80"
                            : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-xs font-medium text-slate-100">
                            {run.title}
                          </span>
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] ${outcomeBadgeClass(run.status)}`}
                          >
                            {run.status}
                          </span>
                        </div>
                        <p className="mt-1 truncate font-mono text-[10px] text-slate-500">
                          {run.id} · {run.durationMs}ms
                        </p>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </aside>

            <section className="space-y-4 lg:col-span-8">
              {!selectedRun ? (
                <div className="rounded-lg border border-dashed border-slate-800 p-8 text-center text-sm text-slate-500">
                  Select a run or execute an attack to inspect initial state,
                  attack steps, triggered defenses, reputation deltas, and audit
                  evidence.
                </div>
              ) : (
                <>
                  {/* Header Summary */}
                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <h2 className="text-base font-semibold text-white">
                            {selectedRun.title}
                          </h2>
                          <span
                            className={`rounded border px-2 py-0.5 text-xs ${outcomeBadgeClass(selectedRun.status)}`}
                          >
                            {selectedRun.status}
                          </span>
                        </div>
                        <p className="mt-1 font-mono text-[11px] text-slate-500">
                          {selectedRun.id} · {selectedRun.durationMs} ms ·{" "}
                          {selectedRun.startedAt}
                        </p>
                      </div>
                      <div className="flex gap-2 text-[11px]">
                        <span className="rounded border border-rose-500/40 bg-rose-950/30 px-2 py-0.5 text-rose-200">
                          Rejected: {selectedRun.counts.rejected}
                        </span>
                        <span className="rounded border border-emerald-500/40 bg-emerald-950/30 px-2 py-0.5 text-emerald-200">
                          Accepted: {selectedRun.counts.accepted}
                        </span>
                        {selectedRun.counts.dampened > 0 && (
                          <span className="rounded border border-amber-500/40 bg-amber-950/30 px-2 py-0.5 text-amber-200">
                            Dampened: {selectedRun.counts.dampened}
                          </span>
                        )}
                      </div>
                    </div>
                    <p className="mt-3 text-xs text-slate-300">
                      {selectedRun.summary}
                    </p>
                    {selectedRun.errorMessage && (
                      <p className="mt-2 rounded bg-rose-950/50 px-3 py-2 text-xs text-rose-200">
                        Failure detail: {selectedRun.errorMessage}
                      </p>
                    )}
                    {selectedRun.honestyNote && (
                      <p className="mt-2 rounded border border-amber-500/30 bg-amber-950/25 px-3 py-2 text-[11px] text-amber-200">
                        Honesty note: {selectedRun.honestyNote}
                      </p>
                    )}
                  </div>

                  {/* 1. Initial System State & 5. Reputation Impact */}
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                        1. Initial System State
                      </h3>
                      <p className="mt-2 text-xs text-slate-200">
                        {selectedRun.initialState.label}
                      </p>
                      <dl className="mt-2 grid grid-cols-2 gap-1 text-[11px] text-slate-400">
                        <div>
                          Agents:{" "}
                          <span className="font-mono text-slate-200">
                            {selectedRun.initialState.agentCount}
                          </span>
                        </div>
                        <div>
                          Target:{" "}
                          <span className="font-mono text-slate-200">
                            {fmtScore(selectedRun.initialState.targetTrustScore)}{" "}
                            ({selectedRun.initialState.targetTrustState})
                          </span>
                        </div>
                        <div>
                          Prior Sec Events:{" "}
                          <span className="font-mono text-slate-200">
                            {selectedRun.initialState.securityEventCount}
                          </span>
                        </div>
                        <div>
                          Prior Audit Events:{" "}
                          <span className="font-mono text-slate-200">
                            {selectedRun.initialState.auditEventCount}
                          </span>
                        </div>
                      </dl>
                    </div>

                    <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                        5. Reputation Impact (Before → After)
                      </h3>
                      <dl className="mt-2 space-y-1.5 text-[11px] text-slate-300">
                        <div className="flex justify-between">
                          <span className="text-slate-400">Target Score</span>
                          <span className="font-mono">
                            {fmtScore(selectedRun.beforeTrust?.trustScore)} →{" "}
                            {fmtScore(selectedRun.afterTrust?.trustScore)} (
                            {fmtDelta(
                              selectedRun.beforeTrust?.trustScore,
                              selectedRun.afterTrust?.trustScore
                            )}
                            )
                          </span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Target State</span>
                          <span className="font-mono">
                            {selectedRun.beforeTrust?.trustState ?? "—"} →{" "}
                            {selectedRun.afterTrust?.trustState ?? "—"}
                          </span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-slate-400">Tamper Penalty</span>
                          <span className="font-mono">
                            {fmtScore(selectedRun.afterTrust?.tamperPenalty)}
                          </span>
                        </div>
                        {selectedRun.legitAfter && (
                          <div className="flex justify-between border-t border-slate-800/70 pt-1">
                            <span className="text-slate-400">
                              Backup / Legit Agent
                            </span>
                            <span className="font-mono text-emerald-300">
                              {fmtScore(selectedRun.legitAfter.trustScore)} (
                              {selectedRun.legitAfter.trustState})
                            </span>
                          </div>
                        )}
                      </dl>
                    </div>
                  </div>

                  {/* 2, 3, 4: Attack Attempts, Security Mechanisms, Actual Outcomes */}
                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                    <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                      2–4. Attack Attempts, Triggered Defenses &amp; Outcomes
                    </h3>
                    <div className="space-y-2">
                      {selectedRun.steps.map((st, idx) => (
                        <div
                          key={`${st.stepKey}-${idx}`}
                          className="rounded border border-slate-800 bg-slate-950/60 p-3"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-slate-100">
                              {idx + 1}. {st.label}
                            </span>
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[10px] ${outcomeBadgeClass(st.outcome)}`}
                            >
                              {st.outcome}
                            </span>
                          </div>
                          <p className="mt-1 text-[11px] text-sky-300/90">
                            Defense: {st.mechanism}
                            {st.reasonCode ? ` · ${st.reasonCode}` : ""}
                            {st.httpStatus ? ` (HTTP ${st.httpStatus})` : ""}
                          </p>
                          <p className="mt-1 text-[11px] text-slate-400">
                            {st.detail}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* 6. Related IDs & Audit Evidence */}
                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4 space-y-4">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      6. Identifiers &amp; Immutable Audit Evidence
                    </h3>
                    <dl className="grid grid-cols-1 gap-2 text-[11px] text-slate-400 sm:grid-cols-2">
                      <div>
                        Orgs:{" "}
                        <span className="font-mono text-slate-200">
                          {selectedRun.relatedIds.orgIds.join(", ") || "—"}
                        </span>
                      </div>
                      <div>
                        Workflow:{" "}
                        <span className="font-mono text-slate-200">
                          {selectedRun.relatedIds.workflowId || "—"}
                        </span>
                      </div>
                      <div className="sm:col-span-2">
                        Agents:{" "}
                        <span className="font-mono text-slate-200">
                          {selectedRun.relatedIds.agentIds.join(", ") || "—"}
                        </span>
                      </div>
                      <div className="sm:col-span-2">
                        Tasks:{" "}
                        <span className="font-mono text-slate-200">
                          {selectedRun.relatedIds.taskIds.join(", ") || "—"}
                        </span>
                      </div>
                      <div className="sm:col-span-2">
                        Receipts:{" "}
                        <span className="font-mono text-slate-200">
                          {selectedRun.relatedIds.receiptIds.join(", ") || "—"}
                        </span>
                      </div>
                      {selectedRun.relatedIds.reviewIds.length > 0 && (
                        <div className="sm:col-span-2">
                          Reviews:{" "}
                          <span className="font-mono text-slate-200">
                            {selectedRun.relatedIds.reviewIds.join(", ")}
                          </span>
                        </div>
                      )}
                    </dl>

                    <div>
                      <h4 className="mb-1.5 text-xs font-medium text-rose-300">
                        Security Events ({selectedRun.securityEvents.length})
                      </h4>
                      {selectedRun.securityEvents.length === 0 ? (
                        <p className="text-[11px] text-slate-500">
                          No new security events captured.
                        </p>
                      ) : (
                        <ul className="max-h-48 space-y-1 overflow-auto rounded bg-slate-950 p-2 font-mono text-[10px]">
                          {selectedRun.securityEvents.map((ev) => (
                            <li
                              key={ev.id}
                              className="border-b border-slate-800/60 pb-1 text-slate-300"
                            >
                              <span className="text-rose-300">{ev.reasonCode}</span>{" "}
                              [{ev.severity}/{ev.outcome}] — {ev.summary}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div>
                      <h4 className="mb-1.5 text-xs font-medium text-sky-300">
                        Audit Events ({selectedRun.auditEvents.length})
                      </h4>
                      {selectedRun.auditEvents.length === 0 ? (
                        <p className="text-[11px] text-slate-500">
                          No new audit events captured.
                        </p>
                      ) : (
                        <ul className="max-h-48 space-y-1 overflow-auto rounded bg-slate-950 p-2 font-mono text-[10px]">
                          {selectedRun.auditEvents.map((ev) => (
                            <li
                              key={ev.id}
                              className="border-b border-slate-800/60 pb-1 text-slate-300"
                            >
                              <span className="text-sky-300">{ev.action}</span>{" "}
                              [{ev.outcome}] {ev.targetType}:{ev.targetId}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                </>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
