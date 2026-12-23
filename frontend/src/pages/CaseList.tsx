import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { DeletionsPanel } from "../components/Deletions";
import { Icon } from "../components/icons";
import { useCommands } from "../components/Palette";
import { PaneHead, splitName } from "../components/Shell";
import { Empty, ErrorNote, Modal, SevSign, fmtAgo, fmtDate, useAction, useLoad } from "../components/ui";
import { Case } from "../types";
import { useCan, useWorkspace } from "../workspace";
import { CaseDialog, converting } from "./Cases";

const plain = (s: string) =>
  s
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
const nf = (n: number) => n.toLocaleString("fr-FR");
const s = (n: number) => (n > 1 ? "s" : "");

/** "c.martel" becomes CM, "ana" AN. */
function initials(name: string) {
  const parts = name.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  return (parts.length > 1 ? parts[0][0] + parts[1][0] : name.slice(0, 2)).toUpperCase();
}

function Members({ names }: { names: string[] }) {
  if (!names.length) return <span />;
  const shown = names.length > 3 ? names.slice(0, 2) : names;
  return (
    <span className="avatars" title={names.join(", ")} aria-label={`Membres : ${names.join(", ")}`} role="img">
      {shown.map((n) => (
        <span key={n} className="avatar">
          {initials(n)}
        </span>
      ))}
      {names.length > shown.length && <span className="avatar more">+{names.length - shown.length}</span>}
    </span>
  );
}

function Row({ c, onJoin }: { c: Case; onJoin: (c: Case) => void }) {
  const [ref, name] = splitName(c.name);
  const ready = c.state === "ready" && c.member;
  const cells = (
    <>
      <span className="mono muted ellipsis">{ref || "—"}</span>
      <span className="case-name">
        <span className="ellipsis" title={c.description ? `${c.name}\n${c.description}` : c.name}>
          {name}
        </span>
        {c.state !== "ready" && (c.state_error ? <span className="badge err">Conversion échouée</span> : <span className="badge busy">Conversion</span>)}
      </span>
      <span className="case-sev">
        {ready && c.critical_rules > 0 && (
          <span title={`${nf(c.critical_rules)} règle${s(c.critical_rules)} critique${s(c.critical_rules)} avec une détection ouverte`}>
            <SevSign s="critical" />
            {nf(c.critical_rules)}
          </span>
        )}
        {ready && c.high_rules > 0 && (
          <span title={`${nf(c.high_rules)} règle${s(c.high_rules)} élevée${s(c.high_rules)} avec une détection ouverte`}>
            <SevSign s="high" />
            {nf(c.high_rules)}
          </span>
        )}
      </span>
      <span className={`num${ready && c.to_triage ? "" : " muted"}`} title="Règles dont une détection n'a pas encore été regardée">
        {ready ? nf(c.to_triage) : "—"}
      </span>
      <span className="num muted">{ready ? nf(c.machines) : "—"}</span>
      <Members names={c.members ?? []} />
      <span className="muted ellipsis" title={c.last_activity ? `Dernière activité : ${fmtDate(c.last_activity)}` : undefined}>
        {ready && c.last_activity ? fmtAgo(c.last_activity) : "—"}
      </span>
    </>
  );
  return (
    <li>
      {c.member ? (
        <Link className={`case-row${c.status === "closed" ? " closed" : ""}`} to={`/cases/${c.id}`}>
          {cells}
        </Link>
      ) : (
        // Seen by a holder of cases.admin only: the name, and a way in.
        <div className="case-row foreign">
          <span className="mono muted ellipsis">{ref || "—"}</span>
          <span className="case-name">
            <span className="ellipsis muted" title={c.name}>
              {name}
            </span>
            <button className="small" title="Vous n'êtes pas membre de ce dossier" onClick={() => onJoin(c)}>
              Rejoindre
            </button>
          </span>
        </div>
      )}
    </li>
  );
}

function JoinDialog({ c, onClose, onDone }: { c: Case; onClose: () => void; onDone: () => void }) {
  const act = useAction();
  return (
    <Modal
      title="Rejoindre le dossier"
      onClose={onClose}
      footer={
        <>
          <button onClick={onClose}>Annuler</button>
          <button className="primary" disabled={act.busy} onClick={() => act.run(() => api.post(`/cases/${c.id}/join`, {})).then((r) => r !== undefined && onDone())}>
            Rejoindre comme responsable
          </button>
        </>
      }
    >
      <div className="stack-s">
        <p style={{ margin: 0 }}>
          Vous n'êtes pas membre de « {c.name} ». Le rejoindre vous donne accès à ses collectes, ses détections et sa timeline.
        </p>
        <p className="muted" style={{ margin: 0 }}>
          Les membres le verront dans le journal du dossier.
        </p>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

/** Every case of the user: what is left to triage, on how many machines, and when somebody last worked on it. */
export default function CaseList() {
  const can = useCan();
  const nav = useNavigate();
  const workspace = useWorkspace();
  const [params, setParams] = useSearchParams();
  const all = params.get("all") === "1";
  // What is typed filters at once; the address follows, and leads when it changes on its own (Back, a link).
  const asked = params.get("q") ?? "";
  const [q, setText] = useState(asked);
  const [creating, setCreating] = useState(false);
  const [joining, setJoining] = useState<Case | null>(null);
  const search = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const { data, error, reload } = useLoad(() => api.get<Case[]>("/cases"), [], { pollMs: 3000, pollWhile: (d) => d.some(converting) });
  const patch = (changes: Record<string, string>) => {
    const next = new URLSearchParams(window.location.search);
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k);
    setParams(next, { replace: true });
  };

  useEffect(() => {
    if (document.activeElement !== search.current) setText(asked);
  }, [asked]);
  const setQ = (v: string) => {
    setText(v);
    patch({ q: v.trim() });
  };

  const mine = (data ?? []).filter((c) => c.member);
  const foreign = (data ?? []).length - mine.length;
  const needle = plain(q.trim());
  const shown = (all ? (data ?? []) : mine).filter((c) => !needle || plain(`${c.name} ${c.description} ${(c.members ?? []).join(" ")}`).includes(needle));
  const groups = [
    { title: "Ouverts", rows: shown.filter((c) => c.status === "open") },
    { title: "Clos", rows: shown.filter((c) => c.status !== "open") },
  ].filter((g) => g.rows.length);

  const mayCreate = can("cases.create");
  const onKey = (e: KeyboardEvent) => {
    const t = e.target as HTMLElement;
    if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
    if (t.closest("input, select, textarea, dialog, [role=menu]")) return;
    const rows = [...(list.current?.querySelectorAll<HTMLElement>("a.case-row") ?? [])];
    const at = rows.indexOf(document.activeElement as HTMLElement);
    const go = (i: number) => rows[Math.max(0, Math.min(rows.length - 1, i))]?.focus();
    const keys: Record<string, (() => void) | false> = {
      j: () => go(at + 1),
      k: () => go(at < 0 ? 0 : at - 1),
      ArrowDown: () => go(at + 1),
      ArrowUp: () => go(at < 0 ? 0 : at - 1),
      "/": () => search.current?.select(),
      c: mayCreate && (() => setCreating(true)),
    };
    const run = keys[e.key.length === 1 ? e.key.toLowerCase() : e.key];
    if (!run) return;
    e.preventDefault();
    run();
  };
  const latestKey = useRef(onKey);
  latestKey.current = onKey;
  useEffect(() => {
    const h = (e: KeyboardEvent) => latestKey.current(e);
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);
  useCommands(() => ({
    title: "Dossiers",
    items: [mayCreate && { label: "Nouveau dossier…", keys: ["C"], run: () => setCreating(true) }, foreign > 0 && { label: all ? "Mes dossiers seulement" : "Tous les dossiers de la plateforme", run: () => patch({ all: all ? "" : "1" }) }],
  }));

  return (
    <section className="pane cases">
      <PaneHead title="Dossiers">
        <form className="search spacer" role="search" onSubmit={(e) => e.preventDefault()}>
          <Icon n="search" />
          <input
            ref={search}
            value={q}
            placeholder="Nom, référence, membre"
            aria-label="Rechercher un dossier"
            aria-keyshortcuts="/"
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key !== "Escape") return;
              e.currentTarget.blur();
            }}
          />
          {q ? (
            <button type="button" className="ghost icon-btn" onClick={() => setQ("")} aria-label="Effacer la recherche">
              <Icon n="close" />
            </button>
          ) : (
            <kbd aria-hidden="true">/</kbd>
          )}
        </form>
        {mayCreate && (
          <button className="primary" aria-keyshortcuts="C" onClick={() => setCreating(true)}>
            Nouveau dossier
            <kbd aria-hidden="true">C</kbd>
          </button>
        )}
      </PaneHead>
      {foreign > 0 && (
        <div className="pane-bar">
          <div className="tabs" role="group" aria-label="Dossiers affichés">
            <button className={all ? "" : "on"} aria-pressed={!all} onClick={() => patch({ all: "" })}>
              Mes dossiers
              <span className="count">{nf(mine.length)}</span>
            </button>
            <button className={all ? "on" : ""} aria-pressed={all} onClick={() => patch({ all: "1" })} title="Y compris ceux dont vous n'êtes pas membre">
              Tous
              <span className="count">{nf(data?.length ?? 0)}</span>
            </button>
          </div>
        </div>
      )}
      <div className="scroll flush" ref={list}>
        {/* In the scrolling part: its columns stay above those of the rows, scrollbar or not. */}
        <div className="case-row case-cols" aria-hidden="true">
          <span>Référence</span>
          <span>Dossier</span>
          <span>Crit. / élevées</span>
          <span className="num">À traiter</span>
          <span className="num">Machines</span>
          <span>Membres</span>
          <span>Activité</span>
        </div>
        <ErrorNote error={error} />
        {data && !shown.length ? (
          needle ? (
            <Empty title={`Aucun dossier ne contient « ${q.trim()} »`}>
              <button onClick={() => setQ("")}>Effacer la recherche</button>
            </Empty>
          ) : (
            <Empty title="Aucun dossier">
              {mayCreate ? "Créez un dossier pour regrouper les éléments d'un incident." : "Vous n'êtes membre d'aucun dossier. Demandez à un responsable de vous y ajouter."}
            </Empty>
          )
        ) : (
          groups.map((g) => (
            <section key={g.title} aria-label={`Dossiers ${g.title.toLowerCase()}`}>
              <h2 className="f-group">
                {g.title}
                <span className="count">{nf(g.rows.length)}</span>
              </h2>
              <ul className="case-list">
                {g.rows.map((c) => (
                  <Row key={c.id} c={c} onJoin={setJoining} />
                ))}
              </ul>
            </section>
          ))
        )}
        {!data && !error && <div className="skeleton" style={{ height: 160 }} />}
        {can("deletions.manage") && <DeletionsPanel />}
      </div>
      {creating && <CaseDialog onClose={() => setCreating(false)} onSaved={(c) => nav(`/cases/${c.id}`)} />}
      {joining && (
        <JoinDialog
          c={joining}
          onClose={() => setJoining(null)}
          onDone={() => {
            workspace.reload();
            reload();
            nav(`/cases/${joining.id}`);
          }}
        />
      )}
    </section>
  );
}
