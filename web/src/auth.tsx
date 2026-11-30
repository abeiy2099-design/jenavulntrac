import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { api, setCsrf, type Me, type OrgRef } from "./api";

interface Session {
  me: Me | undefined;
  loading: boolean;
  org: OrgRef | null; // the organization being viewed (may be the public demo)
  setOrgId: (id: string) => void;
  refresh: () => Promise<void>;
  canWrite: boolean;
  isDemo: boolean;
}

const Ctx = createContext<Session | null>(null);
const ORG_KEY = "jvt.org";

function readStoredOrg(): string | null {
  try {
    return localStorage.getItem(ORG_KEY);
  } catch {
    return null;
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const [params] = useSearchParams();
  const { data: me, isLoading } = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/auth/me"), staleTime: 60_000 });
  const [orgId, setOrgIdState] = useState<string | null>(readStoredOrg());

  useEffect(() => setCsrf(me?.csrf ?? null), [me?.csrf]);

  const wantDemo = params.get("org") === "demo";
  const org = useMemo<OrgRef | null>(() => {
    if (!me) return null;
    const demo: OrgRef | null = me.demo_org_id
      ? { id: me.demo_org_id, name: "Public demo", slug: "demo", role: "viewer", is_demo: true }
      : null;
    if (wantDemo && demo) return demo;
    const mine = (me.orgs ?? []).find((o) => o.id === orgId) ?? me.orgs[0];
    if (mine) return mine;
    return demo;
  }, [me, orgId, wantDemo]);

  const setOrgId = useCallback((id: string) => {
    setOrgIdState(id);
    try {
      localStorage.setItem(ORG_KEY, id);
    } catch {
      /* storage blocked: selection lasts for this page only */
    }
  }, []);

  const refresh = useCallback(async () => {
    await qc.invalidateQueries();
  }, [qc]);

  const canWrite = !!org && !org.is_demo && ["owner", "admin", "member"].includes(org.role);
  const value: Session = { me, loading: isLoading, org, setOrgId, refresh, canWrite, isDemo: !!org?.is_demo };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): Session {
  const s = useContext(Ctx);
  if (!s) throw new Error("useSession outside SessionProvider");
  return s;
}

export const roleAtLeast = (role: string | undefined, needed: "viewer" | "member" | "admin" | "owner") =>
  ["viewer", "member", "admin", "owner"].indexOf(role ?? "") >= ["viewer", "member", "admin", "owner"].indexOf(needed);
