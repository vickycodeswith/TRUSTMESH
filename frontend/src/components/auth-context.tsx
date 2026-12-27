"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import type { HealthResponse, Organization } from "@/lib/types";

type SessionKind = "none" | "bearer" | "cookie";

interface AuthContextValue {
  apiKey: string;
  org: Organization | null;
  sessionKind: SessionKind;
  connected: boolean;
  connecting: boolean;
  authError: string | null;
  health: HealthResponse | null;
  healthError: string | null;
  connect: (rawKey: string) => Promise<boolean>;
  connectJudge: (accessCode?: string) => Promise<boolean>;
  disconnect: () => void;
  refreshHealth: () => Promise<void>;
  apiFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export class APIError extends Error {
  code: string;
  status: number;

  constructor(code: string, message: string, status: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  // Held strictly in React memory — NEVER written to localStorage, sessionStorage, or URLs.
  // In public-readonly mode, auth uses an HttpOnly; Secure; SameSite=Lax cookie managed by the Hub.
  const [apiKey, setApiKey] = useState("");
  const [org, setOrg] = useState<Organization | null>(null);
  const [sessionKind, setSessionKind] = useState<SessionKind>("none");
  const [connecting, setConnecting] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);

  const refreshHealth = useCallback(async () => {
    try {
      const res = await fetch("/tm/v1/health", {
        cache: "no-store",
        credentials: "include",
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = (await res.json()) as HealthResponse;
      setHealth(data);
      setHealthError(null);
    } catch (e: unknown) {
      setHealth(null);
      setHealthError(e instanceof Error ? e.message : "Hub unreachable");
    }
  }, []);

  useEffect(() => {
    void refreshHealth();
    const id = setInterval(() => {
      void refreshHealth();
    }, 10000);
    return () => clearInterval(id);
  }, [refreshHealth]);

  // Recover an active HttpOnly read-only judge session automatically on page reload.
  useEffect(() => {
    if (!health?.judgeAccessEnabled || sessionKind !== "none") return;
    let cancelled = false;
    fetch("/tm/v1/organizations/me", {
      cache: "no-store",
      credentials: "include",
    })
      .then(async (res) => {
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as Organization;
        if (!cancelled && data.role === "demo") {
          setOrg(data);
          setSessionKind("cookie");
        }
      })
      .catch(() => {
        // Not signed in yet — stay disconnected honestly.
      });
    return () => {
      cancelled = true;
    };
  }, [health?.judgeAccessEnabled, sessionKind]);

  const connect = useCallback(async (rawKey: string): Promise<boolean> => {
    const trimmed = rawKey.trim();
    if (!trimmed) {
      setAuthError("Enter an organization Bearer API key (tm_...).");
      return false;
    }
    setConnecting(true);
    setAuthError(null);
    try {
      const res = await fetch("/tm/v1/organizations/me", {
        cache: "no-store",
        credentials: "include",
        headers: { Authorization: `Bearer ${trimmed}` },
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        const msg =
          body?.error?.message || `Authentication failed (HTTP ${res.status})`;
        setAuthError(msg);
        setApiKey("");
        setOrg(null);
        setSessionKind("none");
        return false;
      }
      setApiKey(trimmed);
      setOrg(body as Organization);
      setSessionKind("bearer");
      setAuthError(null);
      return true;
    } catch (e: unknown) {
      setAuthError(
        e instanceof Error ? e.message : "Unable to reach TRUSTMESH Hub"
      );
      setApiKey("");
      setOrg(null);
      setSessionKind("none");
      return false;
    } finally {
      setConnecting(false);
    }
  }, []);

  const connectJudge = useCallback(
    async (accessCode?: string): Promise<boolean> => {
      setConnecting(true);
      setAuthError(null);
      try {
        const res = await fetch("/tm/v1/judge/session", {
          method: "POST",
          cache: "no-store",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(
            accessCode ? { code: accessCode.trim() } : {}
          ),
        });
        const body = await res.json().catch(() => null);
        if (!res.ok) {
          const msg =
            body?.error?.message ||
            `Read-only judge login failed (HTTP ${res.status})`;
          setAuthError(msg);
          return false;
        }
        setApiKey("");
        setOrg(body.organization as Organization);
        setSessionKind("cookie");
        setAuthError(null);
        return true;
      } catch (e: unknown) {
        setAuthError(
          e instanceof Error ? e.message : "Unable to reach TRUSTMESH Hub"
        );
        return false;
      } finally {
        setConnecting(false);
      }
    },
    []
  );

  const disconnect = useCallback(() => {
    if (sessionKind === "cookie") {
      void fetch("/tm/v1/judge/logout", {
        method: "POST",
        credentials: "include",
      }).catch(() => {});
    }
    setApiKey("");
    setOrg(null);
    setSessionKind("none");
    setAuthError(null);
  }, [sessionKind]);

  const apiFetch = useCallback(
    async <T,>(path: string, init?: RequestInit): Promise<T> => {
      const headers = new Headers(init?.headers);
      if (apiKey) {
        headers.set("Authorization", `Bearer ${apiKey}`);
      }
      if (init?.body && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
      }
      const res = await fetch(path, {
        ...init,
        cache: "no-store",
        credentials: "include",
        headers,
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        const code = body?.error?.code || `HTTP_${res.status}`;
        const msg =
          body?.error?.message || `Request failed (HTTP ${res.status})`;
        throw new APIError(code, msg, res.status);
      }
      return body as T;
    },
    [apiKey]
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      apiKey,
      org,
      sessionKind,
      connected: Boolean(org && (apiKey || sessionKind === "cookie")),
      connecting,
      authError,
      health,
      healthError,
      connect,
      connectJudge,
      disconnect,
      refreshHealth,
      apiFetch,
    }),
    [
      apiKey,
      org,
      sessionKind,
      connecting,
      authError,
      health,
      healthError,
      connect,
      connectJudge,
      disconnect,
      refreshHealth,
      apiFetch,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
