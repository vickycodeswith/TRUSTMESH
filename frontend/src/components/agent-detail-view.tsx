"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useAuth } from "@/components/auth-context";
import {
  DisconnectedState,
  formatDelta,
  formatJSON,
  formatScore,
  formatTimestamp,
  NoticeBox,
  StatusBadge,
} from "@/components/ui-badges";
import type {
  AgentCardRecord,
  AgentRecord,
  AgentTrustDetail,
  ReviewRecord,
} from "@/lib/types";

export function AgentDetailView({ agentId }: { agentId: string }) {
  const { connected, org, apiFetch } = useAuth();
  const [agent, setAgent] = useState<AgentRecord | null>(null);
  const [card, setCard] = useState<AgentCardRecord | null>(null);
  const [trust, setTrust] = useState<AgentTrustDetail | null>(null);
  const [reviews, setReviews] = useState<ReviewRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  const load = useCallback(async () => {
    if (!connected) return;
    setLoading(true);
    setError(null);
    try {
      const [agRes, cardRes, trustRes, revRes] = await Promise.all([
        apiFetch<AgentRecord>(`/tm/v1/agents/${encodeURIComponent(agentId)}`),
        apiFetch<AgentCardRecord>(
          `/tm/v1/agents/${encodeURIComponent(agentId)}/card`
        ).catch(() => null),
        apiFetch<AgentTrustDetail>(
          `/tm/v1/trust/agents/${encodeURIComponent(agentId)}`
        ).catch(() => null),
        apiFetch<{ reviews: ReviewRecord[] }>(
          `/tm/v1/trust/reviews?subjectAgentId=${encodeURIComponent(agentId)}&limit=25`
        ).catch(() => ({ reviews: [] })),
      ]);
      setAgent(agRes);
      setCard(cardRes);
      setTrust(trustRes);
      setReviews(revRes.reviews ?? []);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load agent details");
    } finally {
      setLoading(false);
    }
  }, [connected, agentId, apiFetch]);

  useEffect(() => {
    void load();
  }, [load]);

  async function setStatus(status: "active" | "blocked") {
    if (!agent) return;
    if (
      !window.confirm(
        `Set agent "${agent.name}" operational status to "${status}"?`
      )
    ) {
      return;
    }
    setActionBusy(true);
    setActionMsg(null);
    setError(null);
    try {
      await apiFetch(`/tm/v1/agents/${encodeURIComponent(agent.id)}/block`, {
        method: "POST",
        body: JSON.stringify({
          status,
          reason: `Operator action from Agent Details UI`,
        }),
      });
      setActionMsg(`Operational status updated to ${status}.`);
      await load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Status update failed");
    } finally {
      setActionBusy(false);
    }
  }

  async function recoverQuarantine() {
    if (!agent) return;
    if (
      !window.confirm(
        `Lift operational quarantine on "${agent.name}"? Negative evidence history remains preserved and reputation trust state stays independent.`
      )
    ) {
      return;
    }
    setActionBusy(true);
    setActionMsg(null);
    setError(null);
    try {
      await apiFetch(
        `/tm/v1/trust/agents/${encodeURIComponent(agent.id)}/recover`,
        {
          method: "POST",
          body: JSON.stringify({
            reason: "Admin operational recovery from Agent Details UI",
          }),
        }
      );
      setActionMsg(
        "Operational recovery executed. Negative evidence history remains preserved."
      );
      await load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Recovery failed");
    } finally {
      setActionBusy(false);
    }
  }

  if (!connected) {
    return <DisconnectedState section="Agent Details" />;
  }

  const canManage =
    org && agent && (org.role === "admin" || (org.role === "member" && org.id === agent.orgId));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Link href="/agents" className="text-xs text-sky-300 hover:underline">
            ← Back to Agent Marketplace
          </Link>
          <h1 className="mt-2 text-2xl font-semibold tracking-tight text-white">
            {agent?.name ?? agentId}
          </h1>
          <p className="mt-0.5 font-mono text-xs text-slate-500">{agentId}</p>
        </div>

        {canManage && agent && (
          <div className="flex flex-wrap gap-2">
            {agent.status === "active" ? (
              <button
                type="button"
                disabled={actionBusy}
                onClick={() => void setStatus("blocked")}
                className="rounded border border-rose-500/40 bg-rose-950/30 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-900/40 disabled:opacity-50"
              >
                Block Agent
              </button>
            ) : (
              <button
                type="button"
                disabled={actionBusy}
                onClick={() => void setStatus("active")}
                className="rounded border border-emerald-500/40 bg-emerald-950/30 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-900/40 disabled:opacity-50"
              >
                Restore Active
              </button>
            )}
            {org?.role === "admin" &&
              trust?.snapshot.trustState === "QUARANTINED" && (
                <button
                  type="button"
                  disabled={actionBusy}
                  onClick={() => void recoverQuarantine()}
                  className="rounded border border-amber-500/40 bg-amber-950/30 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-900/40 disabled:opacity-50"
                >
                  Admin Recover Quarantine
                </button>
              )}
          </div>
        )}
      </div>

      {loading && !agent && (
        <p className="text-xs text-slate-400">Loading live agent record…</p>
      )}
      {error && <NoticeBox tone="error" message={error} />}
      {actionMsg && <NoticeBox tone="success" message={actionMsg} />}

      {agent && (
        <>
          <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4 space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge label={agent.status} />
                <StatusBadge label={agent.availability} />
                <StatusBadge label={agent.visibility} />
                {trust && <StatusBadge label={trust.snapshot.trustState} />}
              </div>
              <p className="text-xs text-slate-300">{agent.description}</p>
              <dl className="grid grid-cols-1 gap-2 text-[11px] text-slate-400 sm:grid-cols-2">
                <div>
                  Org ID: <span className="font-mono text-slate-200">{agent.orgId}</span>
                </div>
                <div>
                  Protocol: <span className="font-mono text-slate-200">A2A v{agent.protocolVersion}</span>
                </div>
                <div className="sm:col-span-2">
                  Active Key ID:{" "}
                  <span className="font-mono text-sky-300">{agent.activeKeyId}</span>
                </div>
                <div className="sm:col-span-2">
                  Card SHA-256:{" "}
                  <span className="break-all font-mono text-slate-300">
                    {agent.cardSha256}
                  </span>
                </div>
                <div>
                  Last Seen:{" "}
                  <span className="font-mono text-slate-300">
                    {formatTimestamp(agent.lastSeenAt)}
                  </span>
                </div>
                <div>
                  Expires:{" "}
                  <span className="font-mono text-slate-300">
                    {formatTimestamp(agent.expiresAt)}
                  </span>
                </div>
              </dl>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">
                  Trust Breakdown
                </h2>
                {trust && (
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                      trust.recomputedMatch
                        ? "border-emerald-500/40 bg-emerald-950/30 text-emerald-300"
                        : "border-rose-500/40 bg-rose-950/30 text-rose-300"
                    }`}
                  >
                    Recomputed: {trust.recomputedMatch ? "EXACT MATCH" : "MISMATCH"}
                  </span>
                )}
              </div>
              {!trust ? (
                <p className="text-xs text-slate-500">
                  Trust snapshot unavailable for this agent.
                </p>
              ) : (
                <>
                  <div className="grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-3">
                    <ScorePill label="Overall" value={formatScore(trust.snapshot.trustScore)} />
                    <ScorePill label="Identity" value={formatScore(trust.snapshot.identityScore)} />
                    <ScorePill label="Reliability" value={formatScore(trust.snapshot.reliabilityScore)} />
                    <ScorePill label="Verification" value={formatScore(trust.snapshot.verificationScore)} />
                    <ScorePill label="Review" value={formatScore(trust.snapshot.reviewScore)} />
                    <ScorePill label="Tamper Penalty" value={formatScore(trust.snapshot.tamperPenalty)} />
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Evidence: {trust.snapshot.evidenceCount} total (
                    <span className="text-emerald-300">
                      {trust.snapshot.verifiedCount} verified
                    </span>
                    ,{" "}
                    <span className="text-amber-300">
                      {trust.snapshot.partialCount} partial
                    </span>
                    ,{" "}
                    <span className="text-rose-300">
                      {trust.snapshot.failedCount} failed,{" "}
                      {trust.snapshot.tamperedCount} tampered
                    </span>
                    ) · Confidence: {formatScore(trust.snapshot.confidence)}
                  </p>
                  <p className="font-mono text-[10px] text-slate-500">
                    {trust.explanation.formula}
                  </p>
                </>
              )}
            </div>
          </section>

          <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
              <h2 className="mb-3 text-sm font-semibold text-white">
                Capabilities &amp; Endpoints
              </h2>
              <div className="space-y-2">
                {(agent.capabilities ?? []).map((cap) => (
                  <div
                    key={cap.id}
                    className="rounded border border-slate-800 bg-slate-950/60 p-2.5 text-xs"
                  >
                    <p className="font-mono font-medium text-sky-300">{cap.id}</p>
                    <p className="mt-0.5 text-slate-400">{cap.description || cap.name}</p>
                  </div>
                ))}
              </div>
              <h3 className="mb-2 mt-4 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Registered Endpoints
              </h3>
              <ul className="space-y-1.5 text-[11px]">
                {(agent.endpoints ?? []).map((ep) => (
                  <li
                    key={ep.id}
                    className="rounded border border-slate-800 bg-slate-950/60 px-2.5 py-2 font-mono text-slate-300"
                  >
                    {ep.url}{" "}
                    <span className="text-slate-500">
                      ({ep.protocolBinding} v{ep.protocolVersion})
                    </span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
              <h2 className="mb-2 text-sm font-semibold text-white">
                Signed Canonical A2A v1.0.1 Agent Card
              </h2>
              {!card ? (
                <p className="text-xs text-slate-500">Agent card unavailable.</p>
              ) : (
                <>
                  <div className="mb-2 flex items-center gap-2 text-[11px]">
                    <StatusBadge
                      label={card.jwsVerified ? "VERIFIED" : "UNVERIFIED"}
                    />
                    <span className="font-mono text-slate-400">
                      JWS kid: {card.jwsKeyId}
                    </span>
                  </div>
                  <pre className="max-h-72 overflow-auto rounded bg-slate-950 p-3 font-mono text-[10px] text-slate-300">
                    {formatJSON(card.cardJson)}
                  </pre>
                </>
              )}
            </div>
          </section>

          <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
              <h2 className="mb-3 text-sm font-semibold text-white">
                Reputation History ({trust?.recentEvents.length ?? 0})
              </h2>
              {!trust || trust.recentEvents.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No reputation events recorded for this agent yet.
                </p>
              ) : (
                <ul className="max-h-64 space-y-2 overflow-auto text-[11px]">
                  {trust.recentEvents.map((ev) => (
                    <li
                      key={ev.id}
                      className="rounded border border-slate-800 bg-slate-950/60 p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-slate-200">
                          {ev.sourceType}
                        </span>
                        <span
                          className={`font-mono font-semibold ${
                            ev.delta >= 0 ? "text-emerald-300" : "text-rose-300"
                          }`}
                        >
                          {formatDelta(ev.delta)} → {formatScore(ev.scoreAfter)}
                        </span>
                      </div>
                      <p className="mt-1 text-slate-400">{ev.reason}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
              <h2 className="mb-3 text-sm font-semibold text-white">
                Receipt-Backed Reviews ({reviews.length})
              </h2>
              {reviews.length === 0 ? (
                <p className="text-xs text-slate-500">No reviews recorded yet.</p>
              ) : (
                <ul className="max-h-64 space-y-2 overflow-auto text-[11px]">
                  {reviews.map((r) => (
                    <li
                      key={r.id}
                      className="rounded border border-slate-800 bg-slate-950/60 p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-200">
                          Rating {r.rating.toFixed(2)} · {r.outcomeTag}
                        </span>
                        <span className="font-mono text-[10px] text-amber-300">
                          weight {r.effectiveWeight.toFixed(3)} · risk{" "}
                          {r.sybilRiskScore.toFixed(2)}
                        </span>
                      </div>
                      <p className="mt-1 text-slate-400">{r.comment}</p>
                      <p className="mt-1 font-mono text-[10px] text-slate-500">
                        flags: {r.sybilFlagsJson}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
}

function ScorePill({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded border border-slate-800 bg-slate-950/60 px-2.5 py-2">
      <p className="text-[10px] text-slate-500">{label}</p>
      <p className="font-mono text-xs font-semibold text-slate-100">{value}</p>
    </div>
  );
}
