"use client";

import { useCallback, useEffect, useState } from "react";
import { useAuth } from "@/components/auth-context";
import {
  DisconnectedState,
  formatTimestamp,
  NoticeBox,
  StatusBadge,
} from "@/components/ui-badges";
import type { APIKeyRecord, CorpusSummary, HubIdentity } from "@/lib/types";

export default function SettingsPage() {
  const { connected, org, health, apiFetch } = useAuth();
  const [hubID, setHubID] = useState<HubIdentity | null>(null);
  const [keys, setKeys] = useState<APIKeyRecord[]>([]);
  const [corpora, setCorpora] = useState<CorpusSummary[]>([]);
  const [label, setLabel] = useState("local-agent-key");
  const [role, setRole] = useState<"member" | "demo" | "admin">("member");
  const [newPlaintext, setNewPlaintext] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const idRes = await apiFetch<HubIdentity>("/tm/v1/hub/identity").catch(
        () => null
      );
      setHubID(idRes);
      if (!connected) return;
      const [keysRes, corpRes] = await Promise.all([
        apiFetch<{ apiKeys: APIKeyRecord[] }>("/tm/v1/api-keys"),
        apiFetch<{ corpora: CorpusSummary[] }>("/tm/v1/corpora").catch(() => ({
          corpora: [],
        })),
      ]);
      setKeys(keysRes.apiKeys ?? []);
      setCorpora(corpRes.corpora ?? []);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load settings");
    }
  }, [connected, apiFetch]);

  useEffect(() => {
    void load();
  }, [load]);

  async function mintKey(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNewPlaintext(null);
    try {
      const res = await apiFetch<{ apiKey: string; keyRecord: APIKeyRecord }>(
        "/tm/v1/api-keys",
        {
          method: "POST",
          body: JSON.stringify({ label: label.trim() || "api-key", role }),
        }
      );
      setNewPlaintext(res.apiKey);
      await load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to mint API key");
    } finally {
      setBusy(false);
    }
  }

  async function revokeKey(id: string) {
    if (!window.confirm(`Revoke API key ${id}? This takes effect immediately.`)) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/tm/v1/api-keys/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      await load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to revoke API key");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Settings &amp; Security Posture
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Hub public identity, bundled offline corpora, and SHA-256 hashed
          organization API keys. Secrets never persist in browser storage.
        </p>
      </div>

      {/* Public Hub Identity & Local Posture */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4 space-y-2">
          <h2 className="text-sm font-semibold text-white">
            Hub Ed25519 Signing Identity
          </h2>
          {!hubID ? (
            <p className="text-xs text-slate-500">Hub identity unavailable.</p>
          ) : (
            <dl className="space-y-1.5 text-[11px]">
              <div>
                <dt className="text-slate-500">Key ID</dt>
                <dd className="font-mono text-emerald-300">{hubID.keyId}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Public Key (base64url)</dt>
                <dd className="break-all font-mono text-slate-300">
                  {hubID.publicKey}
                </dd>
              </div>
            </dl>
          )}
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900/45 p-4 space-y-2">
          <h2 className="text-sm font-semibold text-white">
            Runtime Security Posture
          </h2>
          <ul className="space-y-1 text-[11px] text-slate-300">
            <li>• Protocol: Canonical A2A v{health?.protocolVersion ?? "1.0.1"} (GET SubscribeToTask)</li>
            <li>• API Keys: SHA-256 hashed server-side; query params rejected</li>
            <li>• Browser Session: In-memory React state only (no localStorage)</li>
            <li>• Demo Mode: {health?.demoMode ? "Enabled (127.0.0.1 bound)" : "Disabled (simulator routes 404)"}</li>
            <li>• LLM Dependency: None (deterministic offline corpus)</li>
          </ul>
        </div>
      </section>

      {!connected ? (
        <DisconnectedState section="organization API keys and corpora" />
      ) : (
        <>
          {error && <NoticeBox tone="error" message={error} />}
          {newPlaintext && (
            <NoticeBox
              tone="warn"
              title="One-time API key created — copy now (never shown again)"
              message={newPlaintext}
            />
          )}

          <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-white">
                Organization API Keys ({org?.name})
              </h2>
              {org && <StatusBadge label={org.role} />}
            </div>

            {org?.role !== "demo" && (
              <form
                onSubmit={(e) => void mintKey(e)}
                className="flex flex-col gap-2 sm:flex-row sm:items-end"
              >
                <div className="flex-1">
                  <label className="block text-[11px] text-slate-400">
                    Label
                  </label>
                  <input
                    value={label}
                    onChange={(e) => setLabel(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                    required
                  />
                </div>
                <div className="w-full sm:w-36">
                  <label className="block text-[11px] text-slate-400">Role</label>
                  <select
                    value={role}
                    onChange={(e) =>
                      setRole(e.target.value as "member" | "demo" | "admin")
                    }
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  >
                    <option value="member">member</option>
                    <option value="demo">demo (read-only)</option>
                    {org?.role === "admin" && (
                      <option value="admin">admin</option>
                    )}
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
                >
                  Mint Key
                </button>
              </form>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-[11px]">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Key ID</th>
                    <th className="py-2 pr-3">Label</th>
                    <th className="py-2 pr-3">Role</th>
                    <th className="py-2 pr-3">Created</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {keys.map((k) => (
                    <tr key={k.id}>
                      <td className="py-2 pr-3 text-slate-200">{k.id}</td>
                      <td className="py-2 pr-3 font-sans text-slate-300">
                        {k.label}
                      </td>
                      <td className="py-2 pr-3">
                        <StatusBadge label={k.role} />
                      </td>
                      <td className="py-2 pr-3 text-slate-500">
                        {formatTimestamp(k.createdAt)}
                      </td>
                      <td className="py-2 pr-3">
                        <StatusBadge label={k.revokedAt ? "REVOKED" : "ACTIVE"} />
                      </td>
                      <td className="py-2 text-right">
                        {!k.revokedAt && org?.role !== "demo" && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void revokeKey(k.id)}
                            className="text-rose-300 hover:underline disabled:opacity-50"
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="rounded-lg border border-slate-800 bg-slate-900/45 p-4">
            <h2 className="mb-3 text-sm font-semibold text-white">
              Deterministic Offline Corpora ({corpora.length})
            </h2>
            {corpora.length === 0 ? (
              <p className="text-xs text-slate-500">No corpora reported.</p>
            ) : (
              <div className="space-y-2">
                {corpora.map((c) => (
                  <div
                    key={c.id}
                    className="rounded border border-slate-800 bg-slate-950/60 p-3 text-xs"
                  >
                    <p className="font-mono font-semibold text-sky-300">{c.id}</p>
                    <p className="mt-0.5 text-slate-300">{c.title}</p>
                    {c.description && (
                      <p className="mt-0.5 text-[11px] text-slate-500">
                        {c.description}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
