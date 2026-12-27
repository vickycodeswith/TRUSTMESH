"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useAuth } from "@/components/auth-context";
import { StatusBadge } from "@/components/ui-badges";

interface NavItem {
  href: string;
  label: string;
  match?: (p: string) => boolean;
  icon: React.ReactNode;
}

const NAV_ITEMS: NavItem[] = [
  {
    href: "/",
    label: "Overview",
    match: (p) => p === "/",
    icon: (
      <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
        <rect x="3" y="3" width="7" height="7" rx="1" />
        <rect x="14" y="3" width="7" height="7" rx="1" />
        <rect x="3" y="14" width="7" height="7" rx="1" />
        <rect x="14" y="14" width="7" height="7" rx="1" />
      </svg>
    ),
  },
  {
    href: "/agents",
    label: "Agent Marketplace",
    match: (p) => p === "/agents" || p.startsWith("/agents/"),
    icon: (
      <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
        <circle cx="9" cy="8" r="3" />
        <path d="M3 19a6 6 0 0 1 12 0" />
        <circle cx="17" cy="9" r="2.5" />
        <path d="M16 14.5a5 5 0 0 1 5 4.5" />
      </svg>
    ),
  },
  {
    href: "/workflows",
    label: "Workflows",
    match: (p) => p.startsWith("/workflows"),
    icon: (
      <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
        <rect x="3" y="4" width="6" height="5" rx="1" />
        <rect x="15" y="4" width="6" height="5" rx="1" />
        <rect x="9" y="15" width="6" height="5" rx="1" />
        <path d="M9 6.5h6M12 6.5V15" />
      </svg>
    ),
  },
  {
    href: "/trust",
    label: "Trust Center",
    match: (p) => p.startsWith("/trust"),
    icon: (
      <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
        <path d="M12 3l7 3v6c0 5-3.5 8.5-7 9-3.5-.5-7-4-7-9V6l7-3Z" />
        <path d="M9 12l2 2 4-4" />
      </svg>
    ),
  },
  {
    href: "/security",
    label: "Attack Simulator",
    match: (p) => p.startsWith("/security"),
    icon: (
      <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
        <path d="M12 9v4m0 4h.01" />
        <path d="M10.3 3.9 2.2 18a2 2 0 0 0 1.7 3h16.2a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" />
      </svg>
    ),
  },
  {
    href: "/demo",
    label: "Guided Demo",
    match: (p) => p.startsWith("/demo"),
    icon: (
      <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
        <circle cx="12" cy="12" r="9" />
        <path d="m10 8 6 4-6 4V8Z" />
      </svg>
    ),
  },
  {
    href: "/audit",
    label: "Activity & Audit",
    match: (p) => p.startsWith("/audit"),
    icon: (
      <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
        <path d="M4 6h16M4 12h16M4 18h10" />
      </svg>
    ),
  },
  {
    href: "/settings",
    label: "Settings",
    match: (p) => p.startsWith("/settings"),
    icon: (
      <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75">
        <circle cx="12" cy="12" r="3" />
        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09c-.66 0-1.25.4-1.51 1Z" />
      </svg>
    ),
  },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() || "/";
  const {
    org,
    connected,
    connecting,
    authError,
    health,
    healthError,
    connect,
    connectJudge,
    disconnect,
  } = useAuth();

  const [mobileOpen, setMobileOpen] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [keyInput, setKeyInput] = useState("");
  const [judgeCode, setJudgeCode] = useState("");

  async function handleConnect(e: React.FormEvent) {
    e.preventDefault();
    const ok = await connect(keyInput);
    if (ok) {
      setKeyInput("");
      setAuthModalOpen(false);
    }
  }

  async function handleJudgeConnect() {
    const ok = await connectJudge(judgeCode || undefined);
    if (ok) {
      setJudgeCode("");
      setAuthModalOpen(false);
    } else {
      setAuthModalOpen(true);
    }
  }

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between">
      <div>
        <div className="flex items-center gap-2.5 border-b border-slate-800/80 px-5 py-4">
          <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-sky-500 to-emerald-500 text-xs font-bold text-slate-950">
            TM
          </span>
          <div>
            <p className="text-sm font-semibold tracking-wide text-white">
              TRUSTMESH
            </p>
            <p className="text-[10px] text-slate-400">
              A2A v{health?.protocolVersion ?? "1.0.1"} Trust Network
            </p>
          </div>
        </div>

        <nav className="mt-4 space-y-1 px-3">
          {NAV_ITEMS.map((item) => {
            const active = item.match ? item.match(pathname) : pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={`flex items-center gap-2.5 rounded-md px-3 py-2 text-xs font-medium transition ${
                  active
                    ? "bg-sky-500/15 text-sky-200 ring-1 ring-inset ring-sky-500/30"
                    : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-100"
                }`}
              >
                <span className={active ? "text-sky-400" : "text-slate-500"}>
                  {item.icon}
                </span>
                {item.label}
              </Link>
            );
          })}
        </nav>
      </div>

      <div className="border-t border-slate-800/80 p-4 text-[11px] text-slate-400">
        <div className="flex items-center justify-between">
          <span>Hub Status</span>
          <span
            className={`inline-flex items-center gap-1.5 font-mono text-[10px] ${
              health?.status === "ok"
                ? "text-emerald-300"
                : healthError
                  ? "text-rose-300"
                  : "text-amber-300"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                health?.status === "ok"
                  ? "bg-emerald-400"
                  : healthError
                    ? "bg-rose-400"
                    : "bg-amber-400"
              }`}
            />
            {health ? health.status.toUpperCase() : healthError ? "OFFLINE" : "..."}
          </span>
        </div>
        {health && (
          <p className="mt-1.5 font-mono text-[10px] text-slate-500">
            {health.milestone} · schema v{health.db.schemaVersion} ·{" "}
            {health.demoMode ? "demo" : "strict"}
          </p>
        )}
        <p className="mt-3 text-[10px] text-slate-500">
          Apache 2.0 · Local SQLite · Zero external APIs
        </p>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#090d16] text-slate-100">
      {/* Desktop sidebar */}
      <aside className="hidden w-60 shrink-0 border-r border-slate-800/80 bg-slate-950/90 md:block">
        <div className="sticky top-0 h-screen overflow-y-auto">
          {sidebarContent}
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 w-64 border-r border-slate-800 bg-slate-950">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-slate-800/80 bg-slate-950/85 px-4 py-3 backdrop-blur sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded border border-slate-700 p-1.5 text-slate-300 hover:bg-slate-800 md:hidden"
              aria-label="Open navigation"
            >
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M4 6h16M4 12h16M4 18h16" />
              </svg>
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span className="hidden sm:inline">TRUSTMESH Console</span>
              <span className="hidden text-slate-600 sm:inline">/</span>
              <span className="font-medium text-slate-100">
                {NAV_ITEMS.find((n) => (n.match ? n.match(pathname) : pathname === n.href))
                  ?.label ?? "Agent Details"}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {health?.deploymentMode === "public-readonly" && (
              <span className="hidden rounded border border-emerald-500/30 bg-emerald-950/30 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide text-emerald-300 sm:inline-flex">
                Public Read-Only
              </span>
            )}
            {health?.demoMode && (
              <span className="hidden rounded border border-amber-500/30 bg-amber-950/30 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide text-amber-300 sm:inline-flex">
                Demo Mode
              </span>
            )}

            {connected && org ? (
              <div className="flex items-center gap-2">
                <div className="hidden items-center gap-2 rounded-md border border-slate-800 bg-slate-900/70 px-2.5 py-1 text-xs sm:flex">
                  <span className="font-medium text-slate-200">{org.name}</span>
                  <StatusBadge label={org.role} />
                </div>
                <button
                  type="button"
                  onClick={disconnect}
                  className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:border-rose-500/50 hover:text-rose-200"
                >
                  Disconnect
                </button>
              </div>
            ) : health?.judgeAccessEnabled ? (
              <button
                type="button"
                onClick={() => void handleJudgeConnect()}
                disabled={connecting}
                className="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                {connecting ? "Opening..." : "Enter Read-Only Judge View"}
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setAuthModalOpen(true)}
                className="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
              >
                Connect API Key
              </button>
            )}
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 sm:py-8">
          {children}
        </main>
      </div>

      {/* In-memory API key modal */}
      {authModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-950 p-6 shadow-2xl">
            <h2 className="text-base font-semibold text-white">
              {health?.judgeAccessEnabled
                ? "Enter Read-Only Judge View"
                : "Connect Organization API Key"}
            </h2>
            {health?.judgeAccessEnabled ? (
              <div className="mt-3 space-y-3">
                <p className="text-xs leading-relaxed text-slate-400">
                  Opens a read-only <code className="font-mono text-slate-300">demo</code>{" "}
                  session using an <code className="font-mono text-slate-300">HttpOnly; Secure; SameSite=Lax</code>{" "}
                  cookie. If this deployment requires a judge passcode, enter it below.
                </p>
                <input
                  type="password"
                  value={judgeCode}
                  onChange={(e) => setJudgeCode(e.target.value)}
                  placeholder="Optional judge access code"
                  className="w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-white focus:border-emerald-500 focus:outline-none"
                />
                {authError && (
                  <p className="rounded border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
                    {authError}
                  </p>
                )}
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setAuthModalOpen(false)}
                    className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    disabled={connecting}
                    onClick={() => void handleJudgeConnect()}
                    className="rounded-md bg-emerald-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    {connecting ? "Opening..." : "Enter Read-Only View"}
                  </button>
                </div>
              </div>
            ) : (
              <>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                  Your Bearer API key is validated live against{" "}
                  <code className="font-mono text-slate-300">/tm/v1/organizations/me</code>{" "}
                  and stored strictly in React memory. It is never written to{" "}
                  <code className="font-mono text-slate-300">localStorage</code>,{" "}
                  <code className="font-mono text-slate-300">sessionStorage</code>,
                  or URLs.
                </p>
                <form onSubmit={(e) => void handleConnect(e)} className="mt-4 space-y-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-300">
                      Bearer API Key
                    </label>
                    <input
                      type="password"
                      autoFocus
                      value={keyInput}
                      onChange={(e) => setKeyInput(e.target.value)}
                      placeholder="tm_..."
                      className="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-white focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                  {authError && (
                    <p className="rounded border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200">
                      {authError}
                    </p>
                  )}
                  <div className="flex justify-end gap-2 pt-2">
                    <button
                      type="button"
                      onClick={() => setAuthModalOpen(false)}
                      className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={connecting}
                      className="rounded-md bg-sky-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
                    >
                      {connecting ? "Verifying..." : "Connect"}
                    </button>
                  </div>
                </form>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
