"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, ApiError } from "./api";
import type { Me, Org } from "./types";

interface SessionValue {
  me: Me | null;
  loading: boolean;
  /** The org the dashboard works in (first membership by default). */
  org: Org | null;
  setOrgId: (id: string) => void;
  reload: () => Promise<Me | null>;
  signOut: () => Promise<void>;
}

const SessionContext = createContext<SessionValue | null>(null);

const ORG_KEY = "sg-org";

export function SessionProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const [orgId, setOrgIdState] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      const m = await api<Me>("/api/v1/me");
      setMe(m);
      return m;
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 401) console.warn("session check failed");
      setMe(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    try {
      setOrgIdState(localStorage.getItem(ORG_KEY));
    } catch {
      /* storage blocked */
    }
    void reload();
  }, [reload]);

  const setOrgId = useCallback((id: string) => {
    setOrgIdState(id);
    try {
      localStorage.setItem(ORG_KEY, id);
    } catch {
      /* storage blocked */
    }
  }, []);

  const signOut = useCallback(async () => {
    try {
      await api("/api/v1/auth/logout", { method: "POST", body: {}, noRefresh: true });
    } finally {
      setMe(null);
    }
  }, []);

  const org = useMemo(() => {
    const orgs = me?.organizations ?? [];
    return orgs.find((o) => o.id === orgId) ?? orgs[0] ?? null;
  }, [me, orgId]);

  const value = useMemo(
    () => ({ me, loading, org, setOrgId, reload, signOut }),
    [me, loading, org, setOrgId, reload, signOut],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const v = useContext(SessionContext);
  if (!v) throw new Error("useSession outside SessionProvider");
  return v;
}
