"use client";

import { useEffect, useState } from "react";
import type { HealthResponse } from "@/lib/types";

type FetchState =
  | { state: "loading" }
  | { state: "ok"; data: HealthResponse }
  | { state: "error"; message: string };

export function HealthStatus() {
  const [result, setResult] = useState<FetchState>({ state: "loading" });

  useEffect(() => {
    const controller = new AbortController();

    fetch("/tm/v1/health", { cache: "no-store", signal: controller.signal })
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const data = (await res.json()) as HealthResponse;
        setResult({ state: "ok", data });
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        const message =
          err instanceof Error ? err.message : "Hub unreachable";
        setResult({ state: "error", message });
      });

    return () => controller.abort();
  }, []);

  if (result.state === "loading") {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 text-sm text-slate-400">
        Checking Hub status at <code className="text-slate-300">/tm/v1/health</code>...
      </div>
    );
  }

  if (result.state === "error") {
    return (
      <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 p-4 text-sm">
        <p className="font-medium text-amber-300">Hub offline ({result.message})</p>
        <p className="mt-1 text-slate-400">
          Start the Go backend with <code className="text-slate-200">make hub</code> to connect SQLite and verify{" "}
          <code className="text-slate-200">/tm/v1/health</code>.
        </p>
      </div>
    );
  }

  const { data } = result;
  return (
    <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-4 text-sm">
      <div className="flex items-center justify-between">
        <span className="font-medium text-emerald-300">
          Hub Status: {data.status.toUpperCase()}
        </span>
        <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
          {data.milestone} · A2A v{data.protocolVersion}
        </span>
      </div>
      <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-2 text-xs text-slate-300 sm:grid-cols-4">
        <div>
          <dt className="text-slate-500">Service</dt>
          <dd className="font-mono">{data.service}</dd>
        </div>
        <div>
          <dt className="text-slate-500">SQLite</dt>
          <dd className="font-mono">
            {data.db.ok ? "OK" : "DEGRADED"} ({data.db.journalMode}, FK {data.db.foreignKeys ? "on" : "off"})
          </dd>
        </div>
        <div>
          <dt className="text-slate-500">Schema / Nonce DB</dt>
          <dd className="font-mono">
            v{data.db.schemaVersion} · {data.nonceDbOk ? "OK" : "ERR"}
          </dd>
        </div>
        <div>
          <dt className="text-slate-500">Mode</dt>
          <dd className="font-mono">{data.demoMode ? "demo" : "strict"}</dd>
        </div>
      </dl>
    </div>
  );
}
