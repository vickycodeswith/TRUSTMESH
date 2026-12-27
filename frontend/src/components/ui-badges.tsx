"use client";

export function badgeClass(value: string): string {
  const v = value.toUpperCase();
  if (
    [
      "COMPLETED",
      "VERIFIED",
      "TRUSTED",
      "ACTIVE",
      "AVAILABLE",
      "PASSED",
      "ALLOWED",
      "OK",
      "TASK_STATE_COMPLETED",
    ].includes(v)
  ) {
    return "border-emerald-500/40 bg-emerald-950/40 text-emerald-300";
  }
  if (
    [
      "RUNNING",
      "ASSIGNED",
      "PENDING",
      "TASK_STATE_WORKING",
      "TASK_STATE_SUBMITTED",
      "ADMIN",
      "PUBLIC",
    ].includes(v)
  ) {
    return "border-sky-500/40 bg-sky-950/40 text-sky-300";
  }
  if (
    [
      "PAUSED",
      "RETRYING",
      "PARTIALLY_VERIFIED",
      "RESTRICTED",
      "DAMPENED",
      "FLAGGED",
      "REROUTED",
      "WARN",
      "DEMO",
      "PRIVATE",
    ].includes(v)
  ) {
    return "border-amber-500/40 bg-amber-950/40 text-amber-300";
  }
  if (
    [
      "FAILED",
      "TAMPERED",
      "CANCELED",
      "QUARANTINED",
      "BLOCKED",
      "REVOKED",
      "OFFLINE",
      "CRITICAL",
      "ERROR",
      "TASK_STATE_FAILED",
      "TASK_STATE_CANCELED",
    ].includes(v)
  ) {
    return "border-rose-500/40 bg-rose-950/40 text-rose-300";
  }
  return "border-slate-700 bg-slate-900 text-slate-300";
}

export function StatusBadge({
  label,
  className = "",
}: {
  label: string;
  className?: string;
}) {
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide ${badgeClass(
        label
      )} ${className}`}
    >
      {label}
    </span>
  );
}

export function NoticeBox({
  tone = "neutral",
  title,
  message,
}: {
  tone?: "neutral" | "error" | "warn" | "success" | "info";
  title?: string;
  message: string;
}) {
  const styles: Record<string, string> = {
    neutral: "border-slate-800 bg-slate-900/40 text-slate-300",
    error: "border-rose-500/40 bg-rose-950/30 text-rose-200",
    warn: "border-amber-500/40 bg-amber-950/30 text-amber-200",
    success: "border-emerald-500/40 bg-emerald-950/25 text-emerald-200",
    info: "border-sky-500/40 bg-sky-950/25 text-sky-200",
  };
  return (
    <div className={`rounded-lg border px-4 py-3 text-xs ${styles[tone]}`}>
      {title && <p className="font-semibold">{title}</p>}
      <p className={title ? "mt-1 opacity-90" : ""}>{message}</p>
    </div>
  );
}

export function DisconnectedState({ section }: { section: string }) {
  return (
    <div className="rounded-lg border border-dashed border-slate-700 bg-slate-900/30 p-8 text-center">
      <p className="text-sm font-medium text-slate-200">
        Connect an organization API key to inspect {section}
      </p>
      <p className="mt-1.5 text-xs text-slate-400">
        Use the <strong className="text-slate-200">Connect API Key</strong>{" "}
        control in the top bar. Keys are validated live against{" "}
        <code className="font-mono text-slate-300">/tm/v1/organizations/me</code>{" "}
        and kept strictly in React memory.
      </p>
    </div>
  );
}

export function formatScore(val?: number | null): string {
  if (typeof val !== "number" || Number.isNaN(val)) return "—";
  return val.toFixed(4);
}

export function formatDelta(val?: number | null): string {
  if (typeof val !== "number" || Number.isNaN(val)) return "—";
  return `${val >= 0 ? "+" : ""}${val.toFixed(4)}`;
}

export function formatShortId(id?: string | null, len = 14): string {
  if (!id) return "—";
  if (id.length <= len + 4) return id;
  return `${id.slice(0, len)}…`;
}

export function formatTimestamp(ts?: string | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString(undefined, {
    hour12: false,
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatJSON(raw?: string | null): string {
  if (!raw) return "";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}
