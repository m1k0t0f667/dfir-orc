import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useLocation } from "react-router-dom";
import { api } from "../api";
import { splitName } from "./Shell";
import { Icon } from "./icons";
import { engineLabel, fmtDate, useLoad } from "./ui";

export const jobLabel: Record<string, string> = {
  "collector.build": "Génération de collecteur",
  "collection.ingest": "Extraction de collecte",
  "collection.unlock": "Extraction d'archives protégées",
  "collection.move": "Déplacement de collecte",
  "memory.extract": "Extraction depuis la mémoire",
  "analysis.run": "Analyse",
  "sources.update": "Mise à jour des sources",
  "sources.check": "Vérification des versions",
  "yara.compile": "Compilation YARA",
  "velociraptor.catalog": "Catalogue Velociraptor",
};

export type ActivityItem = {
  /** Kind of the job; collection.protected for archives waiting for their password; deletion.case, .collection or .collector. */
  kind: string;
  status: "waiting" | "queued" | "running" | "done" | "failed";
  job_id?: number;
  /** Of a deletion, with the number of what it erases: the name is gone with it. */
  deletion_id?: number;
  target_id?: number;
  case_id?: number;
  case_name?: string;
  collection_id?: number;
  collection?: string;
  hostname?: string;
  collector_id?: number;
  collector?: string;
  engine?: string;
  source?: string;
  archives?: string[];
  error?: string;
  created_at: string;
  started_at?: string;
  finished_at?: string;
};
export type ActivityFeed = { waiting: ActivityItem[]; running: ActivityItem[]; done: ActivityItem[] };

/** "40 s", "7 min", "3 h", "2 j": how long ago, or for how long. */
function span(from: string | undefined, now: number) {
  if (!from) return "";
  const sec = Math.max(0, (now - new Date(from).getTime()) / 1000);
  if (sec < 60) return `${Math.round(sec)} s`;
  if (sec < 3600) return `${Math.round(sec / 60)} min`;
  if (sec < 86400) return `${Math.round(sec / 3600)} h`;
  return `${Math.round(sec / 86400)} j`;
}

const deleted: Record<string, string> = { "deletion.case": "d'un dossier", "deletion.collection": "d'une collecte", "deletion.collector": "d'un collecteur" };

function title(a: ActivityItem) {
  if (a.kind === "collection.protected") return "Archive protégée";
  if (a.deletion_id) return `Suppression ${deleted[a.kind] ?? ""}`;
  if (a.kind === "analysis.run" && a.engine) return `Analyse ${engineLabel[a.engine] ?? a.engine}`;
  return jobLabel[a.kind] ?? a.kind;
}

/** Where the thing worked on is: its machine or its name, then its case. */
function where(a: ActivityItem) {
  if (a.deletion_id) return `n° ${a.target_id}`;
  const what = a.hostname || a.collection || a.collector || a.source || "";
  const [ref, name] = splitName(a.case_name ?? "");
  return [what, ref || name].filter(Boolean).join(", ");
}

function target(a: ActivityItem) {
  // A case has its page; the others are followed at the foot of the list of cases.
  if (a.deletion_id) return a.kind === "deletion.case" ? `/cases/${a.target_id}/delete?deletion=${a.deletion_id}` : "/cases";
  if (a.collection_id) return `/collections/${a.collection_id}`;
  if (a.collector_id) return `/collectors/${a.collector_id}`;
  if (a.kind.startsWith("sources.")) return "/sources";
  if (a.kind === "yara.compile") return "/yara";
  return "/jobs";
}

function Job({ a, now, onGo }: { a: ActivityItem; now: number; onGo: () => void }) {
  const when =
    a.status === "queued"
      ? "en attente"
      : a.status === "running"
        ? span(a.started_at ?? a.created_at, now)
        : a.status === "waiting"
          ? span(a.created_at, now)
          : `il y a ${span(a.finished_at ?? a.created_at, now)}`;
  const stamp = a.finished_at ?? a.started_at ?? a.created_at;
  return (
    <Link className="job" to={target(a)} onClick={onGo}>
      <span className="job-line">
        <span className="ellipsis">{title(a)}</span>
        {a.status === "failed" && <span className="badge err">{a.deletion_id ? "Incomplète" : "Échec"}</span>}
        <span className="muted num spacer" title={fmtDate(stamp)}>
          {when}
        </span>
      </span>
      <span className="job-line muted small">
        <span className="ellipsis">{where(a)}</span>
      </span>
      {a.status === "waiting" && !a.deletion_id && (
        <span className="job-note">
          <b>Mot de passe requis.</b> {a.archives?.join(", ")} {(a.archives?.length ?? 0) > 1 ? "ont été mises" : "a été mise"} de côté à l'extraction.
        </span>
      )}
      {a.status === "failed" && a.error && <span className="job-note err">{a.error}</span>}
    </Link>
  );
}

/**
 * What waits for the user, what is running and what has just ended, in their
 * cases: a button of the sidebar, and the panel it opens.
 */
export function Activity() {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const { pathname } = useLocation();
  const [now, setNow] = useState(Date.now);
  const busy = useRef(false);
  // Often while something runs or the panel is open, seldom otherwise.
  const feed = useLoad(() => api.get<ActivityFeed>("/activity"), [], { pollMs: open || busy.current ? 3000 : 20000 });
  const { waiting = [], running = [], done = [] } = feed.data ?? {};
  busy.current = running.length > 0;

  const close = (refocus = true) => {
    setOpen(false);
    if (refocus) trigger.current?.focus();
  };
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return;
    setNow(Date.now());
    void feed.reload();
    const tick = window.setInterval(() => setNow(Date.now()), 1000);
    const outside = (e: PointerEvent) => {
      const t = e.target as Node;
      if (!panel.current?.contains(t) && !trigger.current?.contains(t)) setOpen(false);
    };
    const dismiss = () => setOpen(false);
    window.addEventListener("pointerdown", outside);
    window.addEventListener("resize", dismiss);
    return () => {
      window.clearInterval(tick);
      window.removeEventListener("pointerdown", outside);
      window.removeEventListener("resize", dismiss);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  useLayoutEffect(() => {
    const el = panel.current;
    const r = trigger.current?.getBoundingClientRect();
    if (!open || !el || !r) return;
    el.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${r.bottom + 4}px`;
    el.focus();
  }, [open]);

  const label = waiting.length
    ? `Activité : ${waiting.length} élément${waiting.length > 1 ? "s vous attendent" : " vous attend"}`
    : running.length
      ? `Activité : ${running.length} tâche${running.length > 1 ? "s" : ""} en cours`
      : "Activité";
  const groups: [string, ActivityItem[]][] = [
    ["Vous attend", waiting],
    ["En cours", running],
    ["Terminé", done],
  ];
  return (
    <>
      <button
        ref={trigger}
        type="button"
        className="ghost icon-btn activity-btn"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-label={label}
        title={label}
        data-state={waiting.length ? "waiting" : running.length ? "running" : undefined}
        onClick={() => (open ? close() : setOpen(true))}
      >
        <Icon n="activity" />
      </button>
      {open &&
        createPortal(
          <div
            ref={panel}
            className="menu activity"
            role="dialog"
            aria-label="Activité"
            tabIndex={-1}
            onKeyDown={(e) => {
              // The page's own shortcuts stay quiet while the panel is open.
              e.stopPropagation();
              if (e.key === "Escape") close();
            }}
          >
            {feed.error && !feed.data && <p className="activity-empty">L'activité n'a pas pu être lue : {feed.error}</p>}
            {groups.map(
              ([name, items]) =>
                items.length > 0 && (
                  <section key={name} aria-label={name}>
                    <h2 className={`activity-group${items === waiting ? " waiting" : ""}`}>{name}</h2>
                    {items.map((a, i) => (
                      <Job key={a.job_id ?? `w${i}`} a={a} now={now} onGo={() => close(false)} />
                    ))}
                  </section>
                ),
            )}
            {feed.data && waiting.length + running.length + done.length === 0 && (
              <p className="activity-empty">Rien en cours. Les extractions, analyses et mises à jour des dernières 24 heures apparaîtront ici.</p>
            )}
            <Link className="activity-all" to="/jobs" onClick={() => close(false)}>
              Toutes les tâches
            </Link>
          </div>,
          document.body,
        )}
    </>
  );
}
