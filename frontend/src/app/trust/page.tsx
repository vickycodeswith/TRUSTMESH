"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useAuth } from "@/components/auth-context";
import {
  DisconnectedState,
  formatDelta,
  formatScore,
  formatShortId,
  formatTimestamp,
  NoticeBox,
  StatusBadge,
} from "@/components/ui-badges";
import type {
  ReputationEventRecord,
  ReviewRecord,
  TrustOverviewResponse,
} from "@/lib/types";

export default function TrustCenterPage() {
  const { connected, org, apiFetch } = useAuth();
  const [overview, setOverview] = useState<TrustOverviewResponse | null>(null);
  const [reviews, setReviews] = useState<ReviewRecord[]>([]);
  const [events, setEvents] = useState<ReputationEventRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [recovering, setRecovering] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!connected) return;
    setLoading(true);
    setError(null);
    try {
      const [ovRes, revRes, evRes] = await Promise.all([
        apiFetch<TrustOverviewResponse>("/tm/v1/trust"),
        apiFetch<{ reviews: ReviewRecord[] }>("/tm/v1/trust/reviews?limit=40"),
        apiFetch<{ events: ReputationEventRecord[] }>(
          "/tm/v1/trust/events?limit=40"
        ),
      ]);
      setOverview(ovRes);
      setReviews(revRes.reviews ?? []);
      setEvents(evRes.events ?? []);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load Trust Center");
    } finally {
      setLoading(false);
    }
  }, [connected, apiFetch]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleRecover(agentId: string) {
    if (
      !window.confirm(
        `Lift operational quarantine for ${agentId}? Negative evidence history remains preserved and reputation trust state stays independent.`
      )
    ) {
      return;
    }
    setRecovering(agentId);
    setError(null);
    setMsg(null);
    try {
      await apiFetch(
        `/tm/v1/trust/agents/${encodeURIComponent(agentId)}/recover`,
        {
          method: "POST",
          body: JSON.stringify({ reason: "Admin review in Trust Center" }),
        }
      );
      setMsg(
        `Operational recovery applied to ${agentId}. Reputation remains computed strictly from immutable evidence.`
      );
      await load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Recovery failed");
    } finally {
      setRecovering(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Trust Center
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Reproducible Bayesian/EWMA reputation scores, deterministic
            verification counts, receipt-backed reviews, Sybil risk signals, and
            quarantine status.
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

      <NoticeBox
        tone="warn"
        title="Important limitation — Heuristic Sybil resistance"
        message="Sybil and collusion resistance in TRUSTMESH uses transparent heuristic risk indicators (same-org damping, new-account pair flags, reciprocal damping, concentration & 24h burst checks). Without external proof-of-personhood or stake, it does NOT guarantee absolute identity uniqueness against well-resourced external organizations."
      />

      {!connected ? (
        <DisconnectedState section="the Trust Center" />
      ) : (
        <>
          {error && <NoticeBox tone="error" message={error} />}
          {msg && <NoticeBox tone="success" message={msg} />}

          {overview && (
            <section className="grid grid-cols-1 gap-4 lg:grid-cols-3">
              <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4 lg:col-span-2">
                <h2 className="text-sm font-semibold text-white">
                  Scoring Model ({overview.model.version})
                </h2>
                <p className="mt-1 font-mono text-[11px] text-sky-300">
                  clamp({overview.model.weightIdentity}*Identity +{" "}
                  {overview.model.weightReliability}*Reliability +{" "}
                  {overview.model.weightVerification}*Verification +{" "}
                  {overview.model.weightReview}*Review - TamperPenalty, 0, 1)
                </p>
                <p className="mt-2 text-xs text-slate-400">
                  {overview.model.disclaimer}
                </p>
                <dl className="mt-3 grid grid-cols-2 gap-2 text-[11px] text-slate-300 sm:grid-cols-4">
                  <div>
                    Neutral Prior:{" "}
                    <span className="font-mono">{overview.model.neutralPrior}</span>
                  </div>
                  <div>
                    EWMA α (rel/ver):{" "}
                    <span className="font-mono">
                      {overview.model.reliabilityAlpha}/{overview.model.verificationAlpha}
                    </span>
                  </div>
                  <div>
                    Tamper Penalty:{" "}
                    <span className="font-mono">
                      -{overview.model.tamperPenaltyUnit}/event
                    </span>
                  </div>
                  <div>
                    Review Prior Weight:{" "}
                    <span className="font-mono">
                      {overview.model.reviewPriorWeight}
                    </span>
                  </div>
                </dl>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
                <h2 className="text-sm font-semibold text-white">
                  Hub Signing Authority
                </h2>
                <p className="mt-2 text-[11px] text-slate-400">
                  Ed25519 Key ID
                </p>
                <p className="font-mono text-xs text-emerald-300">
                  {overview.hubKey.keyId}
                </p>
                <p className="mt-2 text-[11px] text-slate-400">
                  State Counts
                </p>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {Object.entries(overview.stateCounts).map(([k, v]) => (
                    <span
                      key={k}
                      className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-200"
                    >
                      {k}: {v}
                    </span>
                  ))}
                </div>
              </div>
            </section>
          )}

          {/* Quarantined Agents */}
          {overview && overview.quarantined.length > 0 && (
            <section className="rounded-lg border border-rose-500/40 bg-rose-950/15 p-4">
              <h2 className="mb-3 text-sm font-semibold text-rose-300">
                Quarantined Agents ({overview.quarantined.length})
              </h2>
              <div className="space-y-2">
                {overview.quarantined.map((q) => (
                  <div
                    key={q.agentId}
                    className="flex flex-wrap items-center justify-between gap-3 rounded border border-rose-500/30 bg-slate-950/70 p-3 text-xs"
                  >
                    <div>
                      <Link
                        href={`/agents/${encodeURIComponent(q.agentId)}`}
                        className="font-mono font-semibold text-rose-200 hover:underline"
                      >
                        {q.agentId}
                      </Link>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        Score {formatScore(q.trustScore)} · Tampered:{" "}
                        {q.tamperedCount} · Failed: {q.failedCount} · Penalty: -
                        {formatScore(q.tamperPenalty)}
                      </p>
                    </div>
                    {org?.role === "admin" && (
                      <button
                        type="button"
                        disabled={recovering === q.agentId}
                        onClick={() => void handleRecover(q.agentId)}
                        className="rounded border border-amber-500/40 bg-amber-950/30 px-3 py-1 text-[11px] text-amber-200 hover:bg-amber-900/40 disabled:opacity-50"
                      >
                        {recovering === q.agentId
                          ? "Recovering..."
                          : "Lift Operational Quarantine"}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Reputation Snapshots Table */}
          <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
            <h2 className="mb-3 text-sm font-semibold text-white">
              Agent Reputation Snapshots ({overview?.snapshots.length ?? 0})
            </h2>
            {!overview || overview.snapshots.length === 0 ? (
              <p className="text-xs text-slate-500">
                No reputation snapshots recorded yet.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[11px]">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3">Agent</th>
                      <th className="py-2 pr-3">State</th>
                      <th className="py-2 pr-3 text-right">Score</th>
                      <th className="py-2 pr-3 text-right">ID</th>
                      <th className="py-2 pr-3 text-right">Rel</th>
                      <th className="py-2 pr-3 text-right">Ver</th>
                      <th className="py-2 pr-3 text-right">Rev</th>
                      <th className="py-2 pr-3 text-right">Penalty</th>
                      <th className="py-2 pr-3 text-right">Evidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono">
                    {overview.snapshots.map((s) => (
                      <tr key={s.agentId} className="hover:bg-slate-800/30">
                        <td className="py-2 pr-3">
                          <Link
                            href={`/agents/${encodeURIComponent(s.agentId)}`}
                            className="text-sky-300 hover:underline"
                          >
                            {formatShortId(s.agentId, 16)}
                          </Link>
                        </td>
                        <td className="py-2 pr-3">
                          <StatusBadge label={s.trustState} />
                        </td>
                        <td className="py-2 pr-3 text-right font-semibold text-white">
                          {formatScore(s.trustScore)}
                        </td>
                        <td className="py-2 pr-3 text-right text-slate-300">
                          {s.identityScore.toFixed(2)}
                        </td>
                        <td className="py-2 pr-3 text-right text-slate-300">
                          {s.reliabilityScore.toFixed(2)}
                        </td>
                        <td className="py-2 pr-3 text-right text-slate-300">
                          {s.verificationScore.toFixed(2)}
                        </td>
                        <td className="py-2 pr-3 text-right text-slate-300">
                          {s.reviewScore.toFixed(2)}
                        </td>
                        <td className="py-2 pr-3 text-right text-rose-300">
                          {s.tamperPenalty > 0
                            ? `-${s.tamperPenalty.toFixed(2)}`
                            : "0.00"}
                        </td>
                        <td className="py-2 pr-3 text-right text-slate-400">
                          {s.verifiedCount}v/{s.failedCount}f/{s.tamperedCount}t
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Reviews */}
            <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
              <h2 className="mb-3 text-sm font-semibold text-white">
                Receipt-Backed Reviews ({reviews.length})
              </h2>
              {reviews.length === 0 ? (
                <p className="text-xs text-slate-500">No reviews recorded yet.</p>
              ) : (
                <ul className="max-h-80 space-y-2 overflow-auto text-[11px]">
                  {reviews.map((r) => (
                    <li
                      key={r.id}
                      className="rounded border border-slate-800 bg-slate-950/60 p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-medium text-slate-100">
                          {formatShortId(r.reviewerAgentId, 12)} →{" "}
                          {formatShortId(r.subjectAgentId, 12)}
                        </span>
                        <span className="font-mono text-amber-300">
                          r={r.rating.toFixed(2)} · w={r.effectiveWeight.toFixed(3)}{" "}
                          · risk={r.sybilRiskScore.toFixed(2)}
                        </span>
                      </div>
                      <p className="mt-1 text-slate-400">{r.comment}</p>
                      <p className="mt-1 font-mono text-[10px] text-slate-500">
                        receipt: {formatShortId(r.receiptId, 16)} · flags:{" "}
                        {r.sybilFlagsJson}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {/* Append-only Reputation Events */}
            <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
              <h2 className="mb-3 text-sm font-semibold text-white">
                Reputation Event Ledger ({events.length})
              </h2>
              {events.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No reputation events recorded yet.
                </p>
              ) : (
                <ul className="max-h-80 space-y-2 overflow-auto text-[11px]">
                  {events.map((ev) => (
                    <li
                      key={ev.id}
                      className="rounded border border-slate-800 bg-slate-950/60 p-3"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-slate-200">
                          {formatShortId(ev.agentId, 14)} · {ev.sourceType}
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
                      <div className="mt-1 flex items-center justify-between text-[10px] text-slate-500">
                        <StatusBadge label={ev.trustStateAfter} />
                        <span className="font-mono">
                          {formatTimestamp(ev.createdAt)}
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
