import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { useLocation, useMatch } from "react-router-dom";
import { api } from "./api";
import { useLoad } from "./components/ui";
import { Case } from "./types";

interface Workspace {
  /** Every case the user can open; null until the first answer. */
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
  const current = list.data?.find((c) => c.id === (routed || id)) ?? null;
  const value = useMemo(
    () => ({ cases: list.data, current, enter, reload: list.reload, inCollection, setInCollection }),
    [list.data, current, enter, list.reload, inCollection],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export const useWorkspace = () => useContext(Ctx);
