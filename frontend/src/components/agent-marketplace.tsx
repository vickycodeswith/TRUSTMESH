"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useAuth } from "@/components/auth-context";
import {
  DisconnectedState,
  formatScore,
  formatShortId,
  NoticeBox,
  StatusBadge,
} from "@/components/ui-badges";
import type {
  AgentRecord,
  DiscoverResponse,
  ReputationSnapshotRecord,
} from "@/lib/types";

export function AgentMarketplace() {
  const { connected, apiFetch } = useAuth();
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [trustMap, setTrustMap] = useState<Record<string, ReputationSnapshotRecord>>({});
  const [mode, setMode] = useState<"discover" | "all">("all");
  const [query, setQuery] = useState("");
  const [capability, setCapability] = useState("");
  const [trustState, setTrustState] = useState("");
  const [availableOnly, setAvailableOnly] = useState(false);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!connected) return;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (query.trim()) params.set("q", query.trim());
      if (capability.trim()) params.set("capability", capability.trim());
      if (trustState) params.set("trustState", trustState);
      if (availableOnly) params.set("available", "true");

      if (mode === "discover") {
        const res = await apiFetch<DiscoverResponse>(
          `/tm/v1/agents/discover?${params.toString()}`
        );
        setAgents(res.agents ?? []);
        setTrustMap(res.trust ?? {});
      } else {
        const [allRes, discRes] = await Promise.all([
          apiFetch<{ agents: AgentRecord[] }>(
            `/tm/v1/agents?${params.toString()}`
          ),
          apiFetch<DiscoverResponse>("/tm/v1/agents/discover").catch(() => ({
            agents: [],
            trust: {},
          })),
        ]);
        setAgents(allRes.agents ?? []);
        setTrustMap(discRes.trust ?? {});
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load agents");
    } finally {
      setLoading(false);
    }
  }, [connected, mode, query, capability, trustState, availableOnly, apiFetch]);

  useEffect(() => {
    void load();
  }, [load]);

  const filtered = useMemo(() => {
    if (mode === "discover" || !trustState) return agents;
    return agents.filter((a) => trustMap[a.id]?.trustState === trustState);
  }, [agents, mode, trustState, trustMap]);

  const knownCapabilities = useMemo(() => {
    const set = new Set<string>();
    for (const a of agents) {
      for (const c of a.capabilities ?? []) {
        if (c.id) set.add(c.id);
      }
    }
    return Array.from(set).sort();
  }, [agents]);

  if (!connected) {
    return <DisconnectedState section="the Agent Marketplace" />;
  }

  return (
    <div className="space-y-4">
      <section className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-900/45 p-4 lg:flex-row lg:items-end">
        <div className="flex-1">
          <label className="block text-[11px] font-medium text-slate-400">
            Search name / description
          </label>
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="researcher, writer, verifier..."
            className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white focus:border-sky-500 focus:outline-none"
          />
        </div>
        <div className="w-full lg:w-44">
          <label className="block text-[11px] font-medium text-slate-400">
            Capability
          </label>
          <input
            list="tm-capabilities"
            value={capability}
            onChange={(e) => setCapability(e.target.value)}
            placeholder="e.g. research"
            className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white focus:border-sky-500 focus:outline-none"
          />
          <datalist id="tm-capabilities">
            {knownCapabilities.map((c) => (
              <option key={c} value={c} />
            ))}
          </datalist>
        </div>
        <div className="w-full lg:w-40">
          <label className="block text-[11px] font-medium text-slate-400">
            Trust State
          </label>
          <select
            value={trustState}
            onChange={(e) => setTrustState(e.target.value)}
            className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
          >
            <option value="">All states</option>
            <option value="TRUSTED">TRUSTED</option>
            <option value="VERIFIED">VERIFIED</option>
            <option value="UNVERIFIED">UNVERIFIED</option>
            <option value="RESTRICTED">RESTRICTED</option>
            <option value="QUARANTINED">QUARANTINED</option>
          </select>
        </div>
        <div className="flex items-center gap-3 pb-1 text-xs text-slate-300">
          <label className="inline-flex cursor-pointer items-center gap-1.5">
            <input
              type="checkbox"
              checked={availableOnly}
              onChange={(e) => setAvailableOnly(e.target.checked)}
              className="rounded border-slate-600 bg-slate-950"
            />
            Available
          </label>
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value as "discover" | "all")}
            className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
          >
            <option value="all">Registry (all visible)</option>
            <option value="discover">Discovery (eligible only)</option>
          </select>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="rounded bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
        >
          {loading ? "Loading..." : "Refresh"}
        </button>
      </section>

      {error && <NoticeBox tone="error" message={error} />}

      {filtered.length === 0 ? (
        <div className="rounded-lg border border-dashed border-slate-800 p-8 text-center text-xs text-slate-400">
          No visible agents matched your filters. Start{" "}
          <code className="font-mono text-slate-300">make agents</code> or run
          the Guided Demo to register active workers.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
          {filtered.map((ag) => {
            const snap = trustMap[ag.id];
            return (
              <Link
                key={ag.id}
                href={`/agents/${encodeURIComponent(ag.id)}`}
                className="flex flex-col justify-between rounded-lg border border-slate-800 bg-slate-900/45 p-4 transition hover:border-sky-500/60 hover:bg-slate-900/80"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h2 className="truncate text-sm font-semibold text-white">
                        {ag.name}
                      </h2>
                      <p className="font-mono text-[10px] text-slate-500">
                        {formatShortId(ag.id, 18)}
                      </p>
                    </div>
                    <StatusBadge label={ag.visibility} />
                  </div>
                  <p className="mt-2 line-clamp-2 text-xs text-slate-400">
                    {ag.description || "Registered A2A v1.0.1 agent"}
                  </p>
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {(ag.capabilities ?? []).map((cap) => (
                      <span
                        key={cap.id}
                        className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-sky-300"
                      >
                        {cap.id}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="mt-4 space-y-2 border-t border-slate-800/80 pt-3">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <StatusBadge label={ag.status} />
                    <StatusBadge label={ag.availability} />
                    {snap && <StatusBadge label={snap.trustState} />}
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-slate-400">
                    <span>
                      JWS:{" "}
                      <strong
                        className={
                          ag.jwsVerified ? "text-emerald-300" : "text-rose-300"
                        }
                      >
                        {ag.jwsVerified ? "Verified" : "Unverified"}
                      </strong>
                    </span>
                    <span className="font-mono text-slate-200">
                      Trust: {snap ? formatScore(snap.trustScore) : "—"}
                    </span>
                  </div>
                </div>
              </Link>
            );
          })}
        </div>
      )}
    </div>
  );
}
