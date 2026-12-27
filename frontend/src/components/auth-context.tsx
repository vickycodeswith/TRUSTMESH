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

interface AuthContextValue {
  apiKey: string;
  org: Organization | null;
  connected: boolean;
  connecting: boolean;
  authError: string | null;
  health: HealthResponse | null;
  healthError: string | null;
  connect: (rawKey: string) => Promise<boolean>;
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
  const [apiKey, setApiKey] = useState("");
  const [org, setOrg] = useState<Organization | null>(null);
  const [connecting, setConnecting] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);

  const refreshHealth = useCallback(async () => {
    try {
      const res = await fetch("/tm/v1/health", { cache: "no-store" });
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
        headers: { Authorization: `Bearer ${trimmed}` },
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        const msg =
          body?.error?.message || `Authentication failed (HTTP ${res.status})`;
        setAuthError(msg);
        setApiKey("");
        setOrg(null);
        return false;
      }
      setApiKey(trimmed);
      setOrg(body as Organization);
      setAuthError(null);
      return true;
    } catch (e: unknown) {
      setAuthError(
        e instanceof Error ? e.message : "Unable to reach TRUSTMESH Hub"
      );
      setApiKey("");
      setOrg(null);
      return false;
    } finally {
      setConnecting(false);
    }
  }, []);

  const disconnect = useCallback(() => {
    setApiKey("");
    setOrg(null);
    setAuthError(null);
  }, []);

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
        headers,
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        const code = body?.error?.code || `HTTP_${res.status}`;
        const msg = body?.error?.message || `Request failed (HTTP ${res.status})`;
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
      connected: Boolean(apiKey && org),
      connecting,
      authError,
      health,
      healthError,
      connect,
      disconnect,
      refreshHealth,
      apiFetch,
    }),
    [
      apiKey,
      org,
      connecting,
      authError,
      health,
      healthError,
      connect,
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
