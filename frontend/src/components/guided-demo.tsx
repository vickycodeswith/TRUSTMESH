"use client";

import { useState } from "react";
import { useAuth } from "@/components/auth-context";
import {
  DisconnectedState,
  formatScore,
  NoticeBox,
  StatusBadge,
} from "@/components/ui-badges";
import type {
  AgentTrustDetail,
  AttackRun,
  AuditEvent,
  DiscoverResponse,
  ReceiptBundle,
  ResetResult,
  SecurityEvent,
  TrustOverviewResponse,
  WorkflowDetail,
} from "@/lib/types";

interface StepResult {
  num: number;
  title: string;
  endpoint: string;
  status: "IDLE" | "RUNNING" | "PASSED" | "FAILED";
  summary: string;
  detail?: string;
}

const INITIAL_STEPS: StepResult[] = [
  { num: 1, title: "Discover available agents", endpoint: "GET /tm/v1/agents/discover", status: "IDLE", summary: "Verify active public/org agents." },
  { num: 2, title: "Show identities & trust scores", endpoint: "GET /tm/v1/trust", status: "IDLE", summary: "Inspect Hub Ed25519 key & reputation snapshots." },
  { num: 3, title: "Run real 3-agent workflow", endpoint: "POST /tm/v1/workflows", status: "IDLE", summary: "Execute Researcher → Writer → Verifier." },
  { num: 4, title: "Show persisted A2A tasks & receipts", endpoint: "GET /tm/v1/tasks/{id}/receipts", status: "IDLE", summary: "Inspect immutable Hub-signed receipt." },
  { num: 5, title: "Verify artifact & recompute trust", endpoint: "GET /tm/v1/trust/agents/{id}/recompute", status: "IDLE", summary: "Confirm deterministic score reproduction." },
  { num: 6, title: "Run Attack A — Impersonation", endpoint: "POST /tm/v1/demo/attacks/impersonation", status: "IDLE", summary: "Forged sig, unknown kid, altered body, replay." },
  { num: 7, title: "Run Attack B — Fake Reviews & Sybil", endpoint: "POST /tm/v1/demo/attacks/fake-reviews", status: "IDLE", summary: "Self-review, fake receipt, dup, same-org damping." },
  { num: 8, title: "Run Attack C — Bad Work", endpoint: "POST /tm/v1/demo/attacks/bad-work", status: "IDLE", summary: "Tampered output → quarantine → backup reroute." },
  { num: 9, title: "Show quarantine & recovery impact", endpoint: "Attack C snapshot delta", status: "IDLE", summary: "Verify quarantined agent blocked & backup verified." },
  { num: 10, title: "Show immutable audit evidence", endpoint: "GET /tm/v1/security/events & /audit", status: "IDLE", summary: "Confirm live persisted security & audit ledger." },
];

export function GuidedDemo() {
  const { connected, org, health, apiFetch } = useAuth();
  const [steps, setSteps] = useState<StepResult[]>(INITIAL_STEPS);
  const [running, setRunning] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [globalErr, setGlobalErr] = useState<string | null>(null);
  const [resetNote, setResetNote] = useState<string | null>(null);

  const updateStep = (num: number, patch: Partial<StepResult>) => {
    setSteps((prev) =>
      prev.map((s) => (s.num === num ? { ...s, ...patch } : s))
    );
  };

  async function runGuidedSequence() {
    if (!connected || running) return;
    setRunning(true);
    setGlobalErr(null);
    setResetNote(null);
    setSteps(INITIAL_STEPS);

    let wfDetail: WorkflowDetail | null = null;
    let attackC: AttackRun | null = null;
    let currentStepNum = 1;

    const enterStep = (num: number, summary: string) => {
      currentStepNum = num;
      updateStep(num, { status: "RUNNING", summary });
    };

    try {
      // Step 1: Discover agents
      enterStep(1, "Querying live discovery...");
      const disc = await apiFetch<DiscoverResponse>("/tm/v1/agents/discover");
      if (!disc.agents || disc.agents.length === 0) {
        throw new Error(
          "No eligible agents discovered. Start `make agents` with Researcher, Writer, and Verifier first."
        );
      }
      updateStep(1, {
        status: "PASSED",
        summary: `Discovered ${disc.agents.length} eligible agent(s): ${disc.agents.map((a) => a.name).join(", ")}`,
      });

      // Step 2: Show identities & trust
      enterStep(2, "Fetching trust overview...");
      const trustOv = await apiFetch<TrustOverviewResponse>("/tm/v1/trust");
      updateStep(2, {
        status: "PASSED",
        summary: `Hub key ${trustOv.hubKey.keyId} · ${trustOv.snapshots.length} scored agent snapshot(s).`,
        detail: trustOv.snapshots
          .slice(0, 6)
          .map((s) => `${s.agentId.slice(0, 12)}: ${s.trustState} (${formatScore(s.trustScore)})`)
          .join("\n"),
      });

      // Step 3: Real 3-agent workflow
      enterStep(3, "Starting Researcher → Writer → Verifier workflow...");
      let wf = await apiFetch<WorkflowDetail>("/tm/v1/workflows", {
        method: "POST",
        body: JSON.stringify({
          title: "Guided Demo Collaboration",
          prompt: "Analyze latency, retry storms, authorization isolation, and artifact integrity.",
          corpusId: "incident-pack-01",
          minTrust: 0.45,
          maxRetries: 2,
        }),
      });
      const deadline = Date.now() + 25000;
      while (
        Date.now() < deadline &&
        !["COMPLETED", "FAILED", "CANCELED"].includes(wf.workflow.state)
      ) {
        await new Promise((r) => setTimeout(r, 400));
        wf = await apiFetch<WorkflowDetail>(
          `/tm/v1/workflows/${encodeURIComponent(wf.workflow.id)}`
        );
      }
      wfDetail = wf;
      if (wf.workflow.state !== "COMPLETED") {
        throw new Error(
          `Workflow ${wf.workflow.id} ended in ${wf.workflow.state}: ${wf.workflow.errorMessage || "ensure Researcher, Writer, and Verifier are running"}`
        );
      }
      updateStep(3, {
        status: "PASSED",
        summary: `Workflow ${wf.workflow.id} reached COMPLETED across ${wf.subtasks.length} real subtasks.`,
      });

      // Step 4: Persisted A2A tasks & receipts
      enterStep(4, "Loading receipt bundle...");
      const firstWithTask = wfDetail.subtasks.find((st) => st.a2aTaskId);
      if (!firstWithTask?.a2aTaskId) {
        throw new Error("Workflow subtasks contain no persisted A2A task IDs");
      }
      const bundle = await apiFetch<ReceiptBundle>(
        `/tm/v1/tasks/${encodeURIComponent(firstWithTask.a2aTaskId)}/receipts`
      );
      updateStep(4, {
        status: "PASSED",
        summary: `Task ${firstWithTask.a2aTaskId} → Receipt ${bundle.receipt.id} (${bundle.receipt.verdict}).`,
        detail: `receiptHash: ${bundle.receipt.receiptHash}\noutputSha256: ${bundle.receipt.outputSha256}`,
      });

      // Step 5: Verify artifact & recompute trust
      enterStep(5, "Recomputing trust score from evidence...");
      const recomp = await apiFetch<AgentTrustDetail>(
        `/tm/v1/trust/agents/${encodeURIComponent(bundle.receipt.executorAgentId)}/recompute`
      );
      if (!recomp.recomputedMatch) {
        throw new Error("Recomputed reputation score did not match stored snapshot");
      }
      updateStep(5, {
        status: "PASSED",
        summary: `Exact reproducible match for ${bundle.receipt.executorAgentId} (${formatScore(recomp.snapshot.trustScore)}, ${recomp.snapshot.trustState}).`,
      });

      // Step 6: Attack A
      enterStep(6, "Running Attack A (Impersonation)...");
      const atkA = await apiFetch<AttackRun>("/tm/v1/demo/attacks/impersonation", {
        method: "POST",
      });
      if (atkA.status !== "COMPLETED") {
        throw new Error(atkA.errorMessage || atkA.summary);
      }
      updateStep(6, { status: "PASSED", summary: atkA.summary });

      // Step 7: Attack B
      enterStep(7, "Running Attack B (Fake Reviews & Sybil)...");
      const atkB = await apiFetch<AttackRun>("/tm/v1/demo/attacks/fake-reviews", {
        method: "POST",
      });
      if (atkB.status !== "COMPLETED") {
        throw new Error(atkB.errorMessage || atkB.summary);
      }
      updateStep(7, {
        status: "PASSED",
        summary: atkB.summary,
        detail: atkB.honestyNote,
      });

      // Step 8: Attack C
      enterStep(8, "Running Attack C (Bad Work & Reroute)...");
      attackC = await apiFetch<AttackRun>("/tm/v1/demo/attacks/bad-work", {
        method: "POST",
      });
      if (attackC.status !== "COMPLETED") {
        throw new Error(attackC.errorMessage || attackC.summary);
      }
      updateStep(8, { status: "PASSED", summary: attackC.summary });

      // Step 9: Quarantine & backup impact
      enterStep(9, "Inspecting Attack C quarantine delta...");
      if (!attackC.afterTrust || attackC.afterTrust.trustState !== "QUARANTINED") {
        throw new Error("Bad researcher was not quarantined after tampered work");
      }
      updateStep(9, {
        status: "PASSED",
        summary: `Bad worker ${formatScore(attackC.beforeTrust?.trustScore)} → ${formatScore(attackC.afterTrust.trustScore)} (${attackC.afterTrust.trustState}); backup ${formatScore(attackC.legitAfter?.trustScore)} (${attackC.legitAfter?.trustState}).`,
      });

      // Step 10: Audit evidence
      enterStep(10, "Reading persisted security & audit ledger...");
      const [secRes, audRes] = await Promise.all([
        apiFetch<{ events: SecurityEvent[] }>("/tm/v1/security/events?limit=25"),
        apiFetch<{ events: AuditEvent[] }>("/tm/v1/audit?limit=25"),
      ]);
      updateStep(10, {
        status: "PASSED",
        summary: `Verified ${secRes.events.length} recent security event(s) and ${audRes.events.length} immutable audit event(s).`,
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Step failed";
      updateStep(currentStepNum, { status: "FAILED", summary: msg });
      setGlobalErr(`Guided demo stopped honestly at step ${currentStepNum}: ${msg}`);
    } finally {
      setRunning(false);
    }
  }

  async function handleReset() {
    if (!connected || running || resetting) return;
    setResetting(true);
    setGlobalErr(null);
    setResetNote(null);
    try {
      const res = await apiFetch<ResetResult>("/tm/v1/demo/reset", {
        method: "POST",
      });
      setResetNote(
        `${res.message} (Revoked ${res.revokedAgents?.length ?? 0} simulator agents, closed ${res.closedServers} ephemeral servers.)`
      );
      setSteps(INITIAL_STEPS);
    } catch (e: unknown) {
      setGlobalErr(e instanceof Error ? e.message : "Reset failed");
    } finally {
      setResetting(false);
    }
  }

  if (!connected) {
    return <DisconnectedState section="the Guided Hackathon Demo" />;
  }

  return (
    <div className="space-y-5">
      <section className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <div className="text-xs text-slate-300">
          <p className="font-medium text-white">
            Live Pre-Flight Check
          </p>
          <p className="mt-0.5 text-[11px] text-slate-400">
            Role: <strong className="font-mono text-slate-200">{org?.role}</strong>{" "}
            · Demo mode:{" "}
            <strong
              className={
                health?.demoMode ? "text-emerald-300" : "text-rose-300"
              }
            >
              {health?.demoMode ? "ON" : "OFF (attacks require TM_DEMO_MODE=true)"}
            </strong>{" "}
            · Requires <code className="font-mono">make agents</code> running for steps 1–5.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={running || resetting || org?.role !== "admin"}
            onClick={() => void handleReset()}
            className="rounded border border-amber-500/40 bg-amber-950/30 px-3.5 py-2 text-xs font-medium text-amber-200 hover:bg-amber-900/40 disabled:opacity-50"
          >
            {resetting ? "Resetting..." : "Reset Demo State"}
          </button>
          <button
            type="button"
            disabled={running || resetting || org?.role !== "admin"}
            onClick={() => void runGuidedSequence()}
            className="rounded bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            {running ? "Executing 10-step demo..." : "Run Full 10-Step Live Demo"}
          </button>
        </div>
      </section>

      {org?.role !== "admin" && (
        <NoticeBox
          tone="warn"
          message="Connect with an admin organization API key to execute the guided workflow and attack simulator steps."
        />
      )}
      {globalErr && (
        <NoticeBox tone="error" title="Demo halted" message={globalErr} />
      )}
      {resetNote && (
        <NoticeBox tone="success" title="Reset complete" message={resetNote} />
      )}

      <ol className="space-y-2.5">
        {steps.map((s) => (
          <li
            key={s.num}
            className={`rounded-lg border p-3.5 transition ${
              s.status === "PASSED"
                ? "border-emerald-500/35 bg-emerald-950/15"
                : s.status === "FAILED"
                  ? "border-rose-500/45 bg-rose-950/20"
                  : s.status === "RUNNING"
                    ? "border-sky-500/50 bg-sky-950/20"
                    : "border-slate-800 bg-slate-900/40"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="inline-flex h-5 w-5 items-center justify-center rounded-full bg-slate-800 font-mono text-[10px] font-semibold text-slate-200">
                  {s.num}
                </span>
                <span className="text-xs font-semibold text-white">
                  {s.title}
                </span>
                <code className="hidden font-mono text-[10px] text-slate-500 sm:inline">
                  {s.endpoint}
                </code>
              </div>
              <StatusBadge label={s.status} />
            </div>
            <p className="mt-1.5 pl-7 text-xs text-slate-300">{s.summary}</p>
            {s.detail && (
              <pre className="ml-7 mt-2 overflow-auto rounded bg-slate-950 p-2 font-mono text-[10px] text-slate-400">
                {s.detail}
              </pre>
            )}
          </li>
        ))}
      </ol>
    </div>
  );
}
