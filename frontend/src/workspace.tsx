import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { useLocation, useMatch } from "react-router-dom";
import { api } from "./api";
import { useLoad } from "./components/ui";
import { useAuth } from "./auth";
import { Case, CASE_PERMS, Perm } from "./types";

interface Workspace {
  /** Every case the user belongs to; null until the first answer. */
  cases: Case[] | null;
  /** The case being worked on. It stays while visiting collectors or rules. */
  current: Case | null;
  enter: (id: number) => void;
  reload: () => void;
  /** A collection of the current case is on screen. */
  inCollection: boolean;
  setInCollection: (v: boolean) => void;
}

const Ctx = createContext<Workspace>(null as unknown as Workspace);
const KEY = "currentCase";

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  const match = useMatch("/cases/:id");
  const [id, setId] = useState(() => Number(sessionStorage.getItem(KEY)) || 0);
  const [inCollection, setInCollection] = useState(false);
  // Names and counters follow what the pages change.
  const list = useLoad(() => api.get<Case[]>("/cases"), [pathname], { pollMs: 60000 });
  const enter = useCallback((v: number) => {
    sessionStorage.setItem(KEY, String(v));
    setId(v);
  }, []);
  const routed = Number(match?.params.id) || 0;
  useEffect(() => {
    if (routed) enter(routed);
  }, [routed, enter]);
  // A case that was deleted, or that this account cannot open, is not in the list.
  const mine = useMemo(() => list.data?.filter((c) => c.member) ?? null, [list.data]);
  const current = mine?.find((c) => c.id === (routed || id)) ?? null;
  const value = useMemo(
    () => ({ cases: mine, current, enter, reload: list.reload, inCollection, setInCollection }),
    [mine, current, enter, list.reload, inCollection],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export const useWorkspace = () => useContext(Ctx);

/**
 * can(perm) for the current case, can(perm, caseId) for another one,
 * can(perm, "any") for at least one case of the user. A
 * permission of a case comes from the role in that case; one of the
 * platform, from the role of the account.
 */
export function useCan() {
  const { can: platform } = useAuth();
  const { cases, current } = useWorkspace();
  return useCallback(
    (perm: Perm, caseId?: number | null | "any") => {
      if (!CASE_PERMS.has(perm)) return platform(perm);
      if (caseId === "any") return !!cases?.some((x) => x.permissions.includes(perm));
      const c = caseId == null ? current : cases?.find((x) => x.id === caseId);
      return !!c?.permissions.includes(perm);
    },
    [platform, cases, current],
  );
}
