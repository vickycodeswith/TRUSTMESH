"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useAuth } from "@/components/auth-context";
import {
  formatShortId,
  formatTimestamp,
  NoticeBox,
  StatusBadge,
} from "@/components/ui-badges";
import type {
  AgentRecord,
  AuditEvent,
  SecurityEvent,
  TrustOverviewResponse,
  WorkflowRecord,
} from "@/lib/types";

interface OverviewData {
  agents: AgentRecord[];
  workflows: WorkflowRecord[];
  trust: TrustOverviewResponse | null;
  securityEvents: SecurityEvent[] | null;
  auditEvents: AuditEvent[] | null;
}

export default function OverviewPage() {
  const { connected, org, health, healthError, apiFetch } = useAuth();
  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!connected) {
      setData(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [agentsRes, wfRes, trustRes] = await Promise.all([
        apiFetch<{ agents: AgentRecord[] }>("/tm/v1/agents"),
        apiFetch<{ workflows: WorkflowRecord[] }>("/tm/v1/workflows?limit=20"),
        apiFetch<TrustOverviewResponse>("/tm/v1/trust").catch(() => null),
      ]);

      let securityEvents: SecurityEvent[] | null = null;
      let auditEvents: AuditEvent[] | null = null;
      if (org?.role === "admin" || org?.role === "demo") {
        const [secRes, audRes] = await Promise.all([
          apiFetch<{ events: SecurityEvent[] }>("/tm/v1/security/events?limit=8").catch(
            () => null
          ),
          apiFetch<{ events: AuditEvent[] }>("/tm/v1/audit?limit=8").catch(
            () => null
          ),
        ]);
        securityEvents = secRes?.events ?? null;
        auditEvents = audRes?.events ?? null;
      }

      setData({
        agents: agentsRes.agents ?? [],
        workflows: wfRes.workflows ?? [],
        trust: trustRes,
        securityEvents,
        auditEvents,
      });
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load overview metrics");
    } finally {
      setLoading(false);
    }
  }, [connected, org?.role, apiFetch]);

  useEffect(() => {
    void load();
  }, [load]);

  const verifiedCount = data?.agents.filter((a) => a.jwsVerified).length ?? 0;
  const activeCount = data?.agents.filter((a) => a.status === "active").length ?? 0;
  const completedWfs =
    data?.workflows.filter((w) => w.state === "COMPLETED").length ?? 0;
  const runningWfs =
    data?.workflows.filter((w) => w.state === "RUNNING" || w.state === "PENDING")
      .length ?? 0;
  const quarantinedCount = data?.trust?.quarantined.length ?? 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <span className="inline-flex items-center rounded-full border border-sky-500/30 bg-sky-950/40 px-2.5 py-0.5 text-[11px] font-medium text-sky-300">
            Milestone M6 · Verifiable Multi-Agent Trust Network
          </span>
          <h1 className="mt-2 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
            Network Overview
          </h1>
          <p className="mt-1 max-w-2xl text-xs text-slate-400 sm:text-sm">
            Discover cryptographically verified agents, run real A2A v1.0.1
            collaborations, inspect deterministic receipts, and test defenses
            against impersonation, fake reviews, and tampered work.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link
            href="/demo"
            className="rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-emerald-500"
          >
            Launch Guided Demo
          </Link>
          <Link
            href="/workflows"
            className="rounded-md border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-sky-500/60"
          >
            Run Workflow
          </Link>
          <Link
            href="/security"
            className="rounded-md border border-rose-500/40 bg-rose-950/30 px-3.5 py-2 text-xs font-medium text-rose-200 hover:bg-rose-900/40"
          >
            Attack Simulator
          </Link>
        </div>
      </div>

      {/* Real Hub Health */}
      {healthError ? (
        <NoticeBox
          tone="warn"
          title={`Hub unreachable (${healthError})`}
          message="Start the Go backend with `TM_DEMO_MODE=true TM_ALLOW_LOOPBACK=true ./bin/hub` (or `make hub`) to connect SQLite and load live network state."
        />
      ) : !health ? (
        <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-4 text-xs text-slate-400">
          Checking Hub health at <code className="font-mono">/tm/v1/health</code>...
        </div>
      ) : (
        <section className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              <span className="text-xs font-semibold text-emerald-300">
                Hub {health.status.toUpperCase()}
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                {health.service} · A2A v{health.protocolVersion} · {health.milestone}
              </span>
            </div>
            <StatusBadge label={health.demoMode ? "demo" : "strict"} />
          </div>
          <dl className="mt-3 grid grid-cols-2 gap-3 text-[11px] text-slate-300 sm:grid-cols-4">
            <div>
              <dt className="text-slate-500">SQLite Driver</dt>
              <dd className="font-mono">{health.db.driver}</dd>
            </div>
            <div>
              <dt className="text-slate-500">Journal / FKs</dt>
              <dd className="font-mono">
                {health.db.journalMode} · FK {health.db.foreignKeys ? "on" : "off"}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Schema Version</dt>
              <dd className="font-mono">v{health.db.schemaVersion}</dd>
            </div>
            <div>
              <dt className="text-slate-500">Replay Nonce DB</dt>
              <dd className="font-mono">
                {health.nonceDbOk ? "OK (durable)" : "DEGRADED"}
              </dd>
            </div>
          </dl>
        </section>
      )}

      {error && <NoticeBox tone="error" title="Overview load error" message={error} />}

      {/* Real KPI Cards */}
      {!connected ? (
        <NoticeBox
          tone="info"
          title="Live metrics require authentication"
          message="Click Connect API Key in the top bar to display real agent counts, workflows, trust state breakdowns, security events, and audit logs. Zero placeholder metrics are displayed."
        />
      ) : (
        <>
          <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <MetricCard
              label="Registered Agents"
              value={loading && !data ? "…" : String(data?.agents.length ?? 0)}
              sub={`${activeCount} active · ${verifiedCount} JWS-verified`}
              href="/agents"
            />
            <MetricCard
              label="Workflows"
              value={loading && !data ? "…" : String(data?.workflows.length ?? 0)}
              sub={`${completedWfs} completed · ${runningWfs} active`}
              href="/workflows"
            />
            <MetricCard
              label="Quarantined Agents"
              value={loading && !data ? "…" : String(quarantinedCount)}
              sub={
                data?.trust
                  ? `${data.trust.snapshots.length} scored snapshots`
                  : "Trust data unavailable"
              }
              accent={quarantinedCount > 0 ? "rose" : "emerald"}
              href="/trust"
            />
            <MetricCard
              label="Security Events"
              value={
                data?.securityEvents !== null && data?.securityEvents !== undefined
                  ? String(data.securityEvents.length)
                  : org?.role === "member"
                    ? "Admin"
                    : "…"
              }
              sub={
                org?.role === "member"
                  ? "Scoped to admin/demo roles"
                  : "Latest fetched (max 8)"
              }
              href="/audit"
            />
          </section>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">
                  Trust State Distribution
                </h2>
                <Link href="/trust" className="text-xs text-sky-300 hover:underline">
                  Trust Center →
                </Link>
              </div>
              {!data?.trust ? (
                <p className="text-xs text-slate-500">No trust overview available.</p>
              ) : (
                <div className="space-y-2">
                  {Object.entries(data.trust.stateCounts).map(([state, count]) => {
                    const total = Math.max(data.trust?.snapshots.length ?? 0, 1);
                    const pct = Math.round((count / total) * 100);
                    return (
                      <div key={state} className="space-y-1">
                        <div className="flex items-center justify-between text-[11px]">
                          <StatusBadge label={state} />
                          <span className="font-mono text-slate-300">
                            {count} ({pct}%)
                          </span>
                        </div>
                        <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full rounded-full ${
                              state === "QUARANTINED"
                                ? "bg-rose-500"
                                : state === "RESTRICTED"
                                  ? "bg-amber-500"
                                  : state === "TRUSTED"
                                    ? "bg-emerald-400"
                                    : "bg-sky-500"
                            }`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            <section className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">
                  Recent Audit Activity
                </h2>
                <Link href="/audit" className="text-xs text-sky-300 hover:underline">
                  View all →
                </Link>
              </div>
              {org?.role === "member" ? (
                <p className="text-xs text-slate-500">
                  Global audit logs require an admin or read-only demo role.
                </p>
              ) : !data?.auditEvents || data.auditEvents.length === 0 ? (
                <p className="text-xs text-slate-500">No audit events recorded yet.</p>
              ) : (
                <ul className="space-y-2 text-[11px]">
                  {data.auditEvents.slice(0, 6).map((ev) => (
                    <li
                      key={ev.id}
                      className="flex items-center justify-between gap-2 border-b border-slate-800/60 pb-1.5"
                    >
                      <div className="min-w-0">
                        <span className="font-mono text-sky-300">{ev.action}</span>
                        <span className="ml-2 text-slate-400">
                          {ev.targetType}:{formatShortId(ev.targetId, 12)}
                        </span>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <StatusBadge label={ev.outcome} />
                        <span className="hidden font-mono text-[10px] text-slate-500 sm:inline">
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

      {/* Product Navigation Cards */}
      <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {[
          {
            href: "/agents",
            title: "Agent Marketplace",
            desc: "Search & filter registered agents by capability, availability, and live trust state.",
          },
          {
            href: "/workflows",
            title: "Multi-Agent Workflows",
            desc: "Run real Researcher → Writer → Verifier collaborations with receipts and pause/cancel controls.",
          },
          {
            href: "/trust",
            title: "Trust Center",
            desc: "Inspect Bayesian/EWMA scores, verification evidence, reviews, Sybil flags, and quarantine.",
          },
          {
            href: "/security",
            title: "Attack Simulator",
            desc: "Trigger real Impersonation, Fake Review/Sybil, and Bad-Work attacks against live defenses.",
          },
          {
            href: "/demo",
            title: "Guided Hackathon Demo",
            desc: "Step-by-step 10-stage live walkthrough executing real API calls with zero mocked outputs.",
          },
          {
            href: "/settings",
            title: "Settings & Keys",
            desc: "Manage organization API keys, inspect Hub Ed25519 identity, and view offline corpora.",
          },
        ].map((card) => (
          <Link
            key={card.href}
            href={card.href}
            className="rounded-lg border border-slate-800 bg-slate-900/35 p-4 transition hover:border-sky-500/50 hover:bg-slate-900/70"
          >
            <h3 className="text-sm font-semibold text-white">{card.title}</h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {card.desc}
            </p>
          </Link>
        ))}
      </section>
    </div>
  );
}

function MetricCard({
  label,
  value,
  sub,
  href,
  accent,
}: {
  label: string;
  value: string;
  sub: string;
  href: string;
  accent?: "rose" | "emerald";
}) {
  const valueColor =
    accent === "rose"
      ? "text-rose-300"
      : accent === "emerald"
        ? "text-emerald-300"
        : "text-white";
  return (
    <Link
      href={href}
      className="rounded-lg border border-slate-800 bg-slate-900/45 p-4 transition hover:border-slate-700"
    >
      <p className="text-[11px] uppercase tracking-wider text-slate-500">
        {label}
      </p>
      <p className={`mt-1.5 font-mono text-2xl font-semibold ${valueColor}`}>
        {value}
      </p>
      <p className="mt-1 text-[11px] text-slate-400">{sub}</p>
    </Link>
  );
}
