import { ReactNode, useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { Case } from "../types";
import { useWorkspace, useCan } from "../workspace";
import { Activity } from "./Activity";
import { Icon, IconName } from "./icons";
import { Menu } from "./Menu";
import { MOD } from "./Palette";
import { useLoad } from "./ui";

/** "INC-2026-042 — poste comptabilité" reads better on two lines. */
export function splitName(name: string): [string, string] {
  const m = /^(\S*\d\S*)\s+[—–-]\s+(.+)$/.exec(name);
  return m ? [m[1], m[2]] : ["", name];
}

export const caseViews = {
  findings: { label: "Détections", icon: "list" },
  timeline: { label: "Timeline", icon: "timeline" },
  pivot: { label: "Pivot", icon: "pivot" },
  rare: { label: "Valeurs rares", icon: "rare" },
  iocs: { label: "IOC", icon: "tag" },
  overview: { label: "Machines et collectes", icon: "machines" },
} satisfies Record<string, { label: string; icon: IconName }>;
export type CaseView = keyof typeof caseViews;

function Item({ to, icon, active, count, title, children }: { to: string; icon?: IconName; active: boolean; count?: number; title?: string; children: ReactNode }) {
  return (
    <Link className="nav-item" to={to} aria-current={active ? "page" : undefined} title={title}>
      {icon && <Icon n={icon} />}
      <span className="ellipsis">{children}</span>
      {!!count && <span className="count">{count.toLocaleString("fr-FR")}</span>}
    </Link>
  );
}

function CaseNav({ c }: { c: Case }) {
  const { pathname, search } = useLocation();
  const { inCollection } = useWorkspace();
  const here = pathname === `/cases/${c.id}`;
  const view = (new URLSearchParams(search).get("tab") ?? "overview") as CaseView;
  // Coming back to a view finds its filters again; clicking the open one clears them.
  const left = useRef<Record<string, string>>({});
  useEffect(() => {
    if (here) left.current[`${c.id}:${view}`] = search;
  }, [here, c.id, view, search]);
  return (
    <>
      {(Object.keys(caseViews) as CaseView[]).map((v) => {
        const active = (here && view === v) || (v === "overview" && inCollection);
        return (
          <Item
            key={v}
            to={`/cases/${c.id}${active ? `?tab=${v}` : (left.current[`${c.id}:${v}`] ?? `?tab=${v}`)}`}
            icon={caseViews[v].icon}
            active={active}
            count={v === "findings" ? c.critical + c.high : undefined}
            title={v === "findings" ? "Détections critiques et élevées encore ouvertes" : undefined}
          >
            {caseViews[v].label}
          </Item>
        );
      })}
      <a
        className="nav-item"
        href={`/api/cases/${c.id}/report`}
        target="_blank"
        rel="noopener"
        title="Détections confirmées, chronologie, IOC et versions ; imprimable en PDF. S'ouvre dans un nouvel onglet."
      >
        <Icon n="report" />
        Rapport
      </a>
    </>
  );
}

function Sidebar({ onPassword, onTokens, onPalette, onNavigate }: { onPassword: () => void; onTokens: () => void; onPalette: () => void; onNavigate: () => void }) {
  const { user, logout } = useAuth();
  const can = useCan();
  const { cases, current, inCollection } = useWorkspace();
  const { pathname } = useLocation();
  const dash = useLoad(() => api.get<{ sources: { updates_available: number } }>("/dashboard"), [], { pollMs: 60000 });
  const updates = dash.data?.sources.updates_available ?? 0;
  const open = (cases ?? []).filter((c) => c.status === "open");
  const others = open.filter((c) => c.id !== current?.id).slice(0, 5);
  const under = (...roots: string[]) => roots.some((r) => pathname === r || pathname.startsWith(`${r}/`));
  const [ref, name] = splitName(current?.name ?? "");
  return (
    <nav
      className="side"
      id="side"
      aria-label="Navigation principale"
      // Views of one case share a path: the click is the only sign of a move.
      onClick={(e) => (e.target as Element).closest("a") && onNavigate()}
    >
      <div className="side-top">
        <Link className="brand" to="/" aria-current={pathname === "/" ? "page" : undefined} title="Tableau de bord">
          <img src="/icon.svg" alt="" />
          DFIR Lab
        </Link>
        <Activity />
        <button
          className="ghost icon-btn"
          aria-label="Rechercher ou lancer une commande"
          aria-keyshortcuts={`${MOD === "⌘" ? "Meta" : "Control"}+K`}
          title={`Commande, dossier, IP, hash… (${MOD} K)`}
          onClick={() => {
            onNavigate();
            onPalette();
          }}
        >
          <Icon n="search" />
        </button>
      </div>
      {current && (
        <>
          <Menu
            className="case-btn"
            align="start"
            label={`Changer de dossier (${current.name})`}
            items={[
              ...(open.some((c) => c.id === current.id) ? open : [current, ...open]).map((c) => ({
                label: c.name,
                checked: c.id === current.id,
                to: `/cases/${c.id}`,
              })),
              "separator",
              { label: "Tous les dossiers", icon: "cases", to: "/cases" },
            ]}
          >
            <span className="case-btn-text">
              {(ref || current.status === "closed") && (
                <span className="mono">
                  {ref}
                  {ref && current.status === "closed" && " · "}
                  {current.status === "closed" && "clos"}
                </span>
              )}
              <b>{name}</b>
            </span>
            <Icon n="select" />
          </Menu>
          <CaseNav c={current} />
        </>
      )}
      {others.length > 0 && <div className="side-group">{current ? "Autres dossiers ouverts" : "Dossiers ouverts"}</div>}
      {others.map((c) => (
        <Item key={c.id} to={`/cases/${c.id}`} active={false} count={c.critical + c.high} title={c.name}>
          {splitName(c.name)[1]}
        </Item>
      ))}
      <Item to="/cases" icon="cases" active={pathname === "/cases"}>
        Tous les dossiers
      </Item>
      <div className="side-foot">
        <Item to="/collectors" icon="collector" active={under("/collectors", "/library", "/collections") && !inCollection}>
          Collecteurs
        </Item>
        <Item
          to="/sources"
          icon="rules"
          active={under("/sources", "/yara", "/sigma", "/iocs")}
          count={updates}
          title={updates ? `${updates} mise${updates > 1 ? "s" : ""} à jour disponible${updates > 1 ? "s" : ""}` : undefined}
        >
          Règles et sources
        </Item>
        <Item to="/jobs" icon="admin" active={under("/jobs", "/users")}>
          {can("users.manage") ? "Administration" : "Tâches"}
        </Item>
        <Menu
          className="me"
          align="start"
          label="Mon compte"
          items={[
            ...(user?.has_password ? [{ label: "Changer mon mot de passe", onSelect: onPassword }] : []),
            { label: "Jetons d'API…", onSelect: onTokens },
            { label: "Se déconnecter", onSelect: logout },
          ]}
        >
          <span className="ellipsis">{user?.username}</span>
          <span className="muted small">{user?.role_label}</span>
        </Menu>
      </div>
    </nav>
  );
}

/** The frame: sidebar on the left, panels on the right. Each panel scrolls on its own. */
export function Frame({ onPassword, onTokens, onPalette, children }: { onPassword: () => void; onTokens: () => void; onPalette: () => void; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const { current } = useWorkspace();
  const { pathname } = useLocation();
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [open]);
  return (
    <div className="app" data-nav={open ? "open" : undefined}>
      <div className="topbar">
        <button className="ghost" aria-expanded={open} aria-controls="side" onClick={() => setOpen(!open)}>
          <Icon n="menu" />
          Menu
        </button>
        <span className="ellipsis">{current?.name ?? "DFIR Lab"}</span>
      </div>
      <Sidebar onPassword={onPassword} onTokens={onTokens} onPalette={onPalette} onNavigate={() => setOpen(false)} />
      <div className="side-veil" onClick={() => setOpen(false)} />
      <main className="panes">{children}</main>
    </div>
  );
}

/** One full-width panel: title and actions on top, scrolling content below. */
export function Pane({ head, flush, children }: { head: ReactNode; flush?: boolean; children: ReactNode }) {
  return (
    <section className="pane">
      {head}
      <div className={`scroll ${flush ? "flush" : "page"}`}>{children}</div>
    </section>
  );
}

export function PaneHead({ title, back, children }: { title: string; back?: { to: string; label: string }; children?: ReactNode }) {
  return (
    <header className="pane-head">
      {back && (
        <Link className="btn ghost icon-btn" to={back.to} aria-label={back.label} title={back.label}>
          <Icon n="back" />
        </Link>
      )}
      <h1 className="ellipsis" title={title}>
        {title}
      </h1>
      {children}
    </header>
  );
}

/** Pages that go together, behind one sidebar entry. */
export function Zone({ label, pages }: { label: string; pages: [string, string][] }) {
  const { pathname } = useLocation();
  const scroll = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // Braces matter: recent browsers return a promise, which React would take for a cleanup.
    scroll.current?.scrollTo(0, 0);
  }, [pathname]);
  return (
    <section className="pane">
      <nav className="pane-head tabs" aria-label={label}>
        {pages.map(([to, l]) => (
          <NavLink key={to} to={to}>
            {l}
          </NavLink>
        ))}
      </nav>
      <div className="scroll page" ref={scroll}>
        <Outlet />
      </div>
    </section>
  );
}
