import { ReactNode, useEffect, useId, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { CaseEvent } from "../types";
import { Density, Lanes } from "./Density";
import { useCommands } from "./Palette";
import { Icon } from "./icons";
import { Menu } from "./Menu";
import { Fields, ValueActions } from "./Values";
import { Empty, Highlight, JsonView, Pager, useLoad, usePager } from "./ui";

/** Timeline of one collection, or of every machine of a case merged (ADR 0009). */
export type TimelineScope = { caseId: number; collectionId?: undefined } | { collectionId: number; caseId: number | null };

type Row = Pick<CaseEvent, "id" | "ts" | "artifact" | "message" | "data"> & Partial<Pick<CaseEvent, "collection_id" | "collection_name" | "hostname">>;
type Page = { total: number; total_capped: boolean; max_depth?: number; items: Row[] };
type Artifact = { artifact: string; count: number; hosts?: number };

const SILENCE = 30 * 60_000; // a gap worth telling
const AROUND = 30 * 60_000; // what is kept around an event when the period has to shrink

type Loaded = Page & { key: string; before?: Row };
const keyOf = (e: Row) => `${e.collection_id ?? 0}-${e.id}`;
/** A time as the API gives it, read as UTC whatever zone the server wrote it in. */
const utc = (ts: string) => (ts.endsWith("Z") ? ts : new Date(Date.parse(ts)).toISOString());
const dayFmt = new Intl.DateTimeFormat("fr-FR", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const nf = (n: number) => n.toLocaleString("fr-FR");

/** Milliseconds of a time read in the address or in an event; both are UTC, with or without a zone. */
const ms = (s: string) => Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(s) ? s : `${s}${s.length === 10 ? "T00:00" : ""}Z`);
/** The form the address and the date fields take: UTC, to the second, no zone. */
const stamp = (t: number) => new Date(t).toISOString().slice(0, 19);
/** The API reads a time without seconds as UTC; any other form needs its zone. */
const toApi = (s: string) => (!s || /^\d{4}-\d\d-\d\d(T\d\d:\d\d)?$/.test(s) ? s : new Date(ms(s)).toISOString());

function gapLabel(gap: number): string {
  const min = Math.round(gap / 60_000);
  if (min < 60) return `${min} min`;
  if (min < 24 * 60) return `${Math.floor(min / 60)} h ${String(min % 60).padStart(2, "0")}`;
  return `${Math.floor(min / 1440)} j ${Math.floor((min % 1440) / 60)} h`;
}

/** Where a finding sits in the timeline of its case: its machine, half an hour around it. */
export function timelineLink(caseId: number | null, f: { collection_id: number; ts: string | null }): string {
  const at = f.ts ? Date.parse(f.ts) : NaN;
  const when = isNaN(at) ? "" : `&from=${stamp(at - AROUND)}&to=${stamp(at + AROUND + 999)}&at=${encodeURIComponent(f.ts!)}`;
  return caseId ? `/cases/${caseId}?tab=timeline&host=${f.collection_id}${when}` : `/collections/${f.collection_id}?tab=timeline${when}`;
}

export default function TimelinePanel({ scope, hosts, head }: { scope: TimelineScope; hosts?: { id: number; label: string }[]; head: ReactNode }) {
  const [params, setParams] = useSearchParams();
  const p = (k: string) => params.get(k) ?? "";

  // The URL holds the filters: they survive a reload and can be shared.
  const [q, host, art, from, to, arrive] = [p("q"), p("host"), p("art"), p("from"), p("to"), p("at")];
  const filtering = p("mode") === "filter";
  const undated = p("undated") === "1";
  const desc = p("order") === "desc";
  const text = q.trim();
  // What gets highlighted, as Highlight does it: a single letter would light up the whole page.
  const needle = text.length >= 2 ? text.toLowerCase() : "";
  const searching = filtering ? !!text : !!needle;
  const filtered = !!(q || host || art || from || to || undated);

  const merged = !scope.collectionId;
  const url = merged ? `/cases/${scope.caseId}/timeline` : `/collections/${scope.collectionId}/timeline`;
  const base = { collection_id: merged ? host || undefined : undefined, artifact: art ? [art] : undefined, dated: undated ? "" : "1" };
  const order = desc ? "desc" : "asc";
  // What the list depends on: a text that only highlights does not change it.
  const scopeKey = JSON.stringify([url, host, art, from, to, undated]);
  const listKey = JSON.stringify([scopeKey, filtering ? q : "", desc]);

  // The page is not reset by the filters themselves: reaching an occurrence sets both at once.
  const pager = usePager(merged ? "case-timeline" : "timeline", 200, [url]);
  const { offset, limit } = pager;
  const request = JSON.stringify([listKey, limit, offset]);
  // One event more, the last of the previous page: a silence that falls between two pages is still told.
  const lead = offset > 0 ? 1 : 0;
  const list = useLoad(
    () =>
      api
        .get<Page>(url, { ...base, from: toApi(from), to: toApi(to), order, q: filtering ? q : "", limit: limit + lead, offset: offset - lead })
        .then((d): Loaded => ({ ...d, items: d.items.slice(lead), before: lead ? d.items[0] : undefined, key: request })),
    [request],
  );
  // The rows shown are those asked for: after a change, the previous page stays on screen until the answer.
  const fresh = list.data?.key === request;
  // What is asked for now, for a search that comes back after the filters have changed.
  const live = useRef(request);
  live.current = request;
  const hits = useLoad(
    () => (needle && !filtering ? api.get<Page>(url, { ...base, from: toApi(from), to: toApi(to), q, limit: 1 }) : Promise.resolve(null)),
    [scopeKey, q, filtering],
  );
  const arts = useLoad(() => api.get<Artifact[]>(url.replace(/timeline$/, "artifacts")), [url]);
  // The tracks show the period chosen, or what the events span: they do not follow the other filters.
  const [showLanes, setShowLanes] = useState(() => localStorage.getItem("timeline:lanes") !== "0");
  const window_ = JSON.stringify([url, from, to]);
  const density = useLoad(
    () => (showLanes ? api.get<Density>(`${url}/density`, { from: toApi(from), to: toApi(to) }).then((d) => ({ ...d, key: window_ })) : Promise.resolve(null)),
    [window_, showLanes],
  );

  const rows = list.data?.items ?? [];
  const total = list.data?.total ?? 0;
  const depth = list.data?.max_depth ?? Infinity;
  const isHit = (e: Row) => !!needle && e.message.toLowerCase().includes(needle);

  // ---- current row
  const [picked, setPicked] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const [showDetail, setShowDetail] = useState(() => localStorage.getItem("timeline:detail") !== "0");
  const [message, setMessage] = useState("");
  const lastIndex = useRef(0);
  // The event being reached once its page is loaded: by key, or the first one from a time on.
  // `scope` and `offset` name that page: the period is in the address and the page is not, so they
  // do not change in the same render, and what is loaded in between is not where the event is.
  const want = useRef<{ key?: string; ts: number; tries: number; scope: string; offset: number } | null>(null);
  const due = (w: { scope: string; offset: number }) => w.scope === scopeKey && w.offset === offset;
  const locate = (items: Row[], w: { key?: string; ts: number }) =>
    w.key ? items.findIndex((e) => keyOf(e) === w.key) : items.findIndex((e) => !!e.ts && (desc ? Date.parse(e.ts) <= w.ts : Date.parse(e.ts) >= w.ts));
  // Read while rendering: the page that brings the event shows it current at once, not one frame later.
  const wanted = fresh && want.current && due(want.current) ? locate(rows, want.current) : -1;
  const found = wanted >= 0 ? wanted : rows.findIndex((e) => keyOf(e) === picked);
  const at = found >= 0 ? found : Math.min(picked === null ? 0 : lastIndex.current, rows.length - 1);
  useEffect(() => {
    if (at >= 0) lastIndex.current = at;
  }, [at]);
  const cur: Row | undefined = rows[at];

  const uid = useId();
  const rowId = (i: number) => `${uid}row${i}`;
  // An event reached from elsewhere is shown with what precedes and follows it; one step of J or K only stays in view.
  const center = useRef(false);
  useEffect(() => {
    if (at < 0) return;
    document.getElementById(`${uid}row${at}`)?.scrollIntoView({ block: center.current || want.current ? "center" : "nearest" });
    center.current = false;
  }, [at, uid, list.data]);
  const go = (i: number) => {
    const n = Math.min(Math.max(i, 0), rows.length - 1);
    if (n >= 0) setPicked(keyOf(rows[n]));
  };
  /** From the occurrences alone back to everything around the current one. */
  const around = () => {
    if (!cur?.ts) return patch({ mode: "" });
    arriveKey.current = keyOf(cur);
    patch({ mode: "", at: cur.ts }, { wanted: true });
  };
  /** Opens another page, the cursor on its first row, its last one, or left where it is until an event is reached. */
  const turn = (o: number, land: "start" | "end" | "stay" = "start") => {
    if (land !== "stay") {
      want.current = null;
      setPicked(null);
      lastIndex.current = land === "end" ? Infinity : 0;
    }
    pager.go(o);
  };

  // ---- reaching an event that is not on the page
  const [seeking, setSeeking] = useState(false);
  const settle = (items: Row[], more: boolean) => {
    const w = want.current;
    if (!w || !due(w)) return;
    const i = locate(items, w);
    if (i >= 0) {
      want.current = null;
      center.current = true;
      setPicked(keyOf(items[i]));
    } else if (w.tries > 0 && more) {
      // Events of the same millisecond may have pushed it onto the next page.
      w.tries--;
      w.offset = offset + limit;
      turn(w.offset, "stay");
    } else want.current = null;
  };
  const latestSettle = useRef(settle);
  latestSettle.current = settle;
  useEffect(() => {
    // Not the rows of another page: they stay on screen while the one asked for loads.
    if (list.data && fresh) latestSettle.current(list.data.items, offset + limit < list.data.total);
  }, [list.data, fresh]); // eslint-disable-line react-hooks/exhaustive-deps

  /**
   * Changes filters in the address. `stay` keeps the page and the row: the
   * change does not alter the list. `wanted` keeps the event being reached.
   */
  const patch = (changes: Record<string, string>, o: { offset?: number; wanted?: boolean; stay?: boolean } = {}) => {
    // Read the address bar, not the last render: two quick changes would otherwise undo each other.
    const next = new URLSearchParams(window.location.search);
    if (!o.wanted) {
      want.current = null;
      next.delete("at");
      setMessage("");
    }
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k);
    setParams(next, { replace: true });
    if (o.stay) return;
    turn(o.offset ?? 0, o.wanted ? "stay" : "start");
  };

  /**
   * Opens the page holding an event. Its page is the number of events before
   * it, which the API counts up to a limit: past it, the period shrinks around
   * the event instead.
   */
  const jump = async (t: { key?: string; ts: number }) => {
    const [lo, hi] = [from ? ms(from) : -Infinity, to ? ms(to) : Infinity];
    const asked = request;
    for (const margin of [null, AROUND, 60_000, 0]) {
      const start = margin === null ? from : stamp(Math.max(lo, t.ts - margin));
      const end = margin === null ? to : stamp(Math.min(hi, t.ts + margin + 999));
      const before = await api.get<Page>(url, {
        ...base,
        ...(desc ? { from: new Date(t.ts + 1).toISOString(), to: toApi(end) } : { from: toApi(start), to: new Date(t.ts - 1).toISOString() }),
        q: filtering ? q : "",
        limit: 1,
      });
      if (live.current !== asked) return false;
      if (before.total_capped || before.total >= depth) continue;
      const o = Math.floor(before.total / limit) * limit;
      const period = margin === null ? [from, to] : desc ? [from, end] : [start, to];
      want.current = { ...t, tries: 2, scope: JSON.stringify([url, host, art, ...period, undated]), offset: o };
      if (margin !== null) {
        patch(desc ? { to: end } : { from: start }, { offset: o, wanted: true });
        setMessage("Période resserrée autour de l'occurrence : la timeline ne se parcourt pas aussi loin d'un seul tenant.");
      } else if (o !== offset) turn(o, "stay");
      else settle(rows, offset + limit < total);
      return true;
    }
    setMessage("Trop d'événements au même instant pour atteindre celui-ci : resserrez la période ou filtrez.");
    return false;
  };

  /**
   * Next or previous occurrence of the text searched: on the page, else
   * wherever it is in the period. Says whether one was reached.
   */
  const seek = async (dir: 1 | -1, quiet = false): Promise<boolean> => {
    // Not on a page that is being replaced: the rows on screen are no longer those the answer will bring.
    if (!searching || seeking || !fresh) return false;
    const say = (m: string) => {
      if (!quiet) setMessage(m);
      return false;
    };
    setMessage("");
    if (filtering) {
      // Every row is an occurrence: past the end of the page, the next one opens the next page.
      if (at + dir >= 0 && at + dir < rows.length) go(at + dir);
      else if (dir > 0 ? offset + limit < Math.min(total, depth) : offset > 0) turn(offset + dir * limit, dir < 0 ? "end" : "start");
      else
        return say(dir > 0 ? "Dernière occurrence de cette période." : "Première occurrence de cette période.");
      return true;
    }
    for (let i = at + dir; i >= 0 && i < rows.length; i += dir)
      if (isHit(rows[i])) {
        center.current = true;
        go(i);
        return true;
      }
    const edge = dir > 0 ? rows[rows.length - 1] : rows[0];
    const later = dir > 0 !== desc; // later in time, whatever the order shown
    const none = dir > 0 ? "Aucune occurrence plus loin dans cette période." : "Aucune occurrence avant dans cette période.";
    if (edge && !edge.ts) return say(none);
    // The page ends within a millisecond that may hold other events: ask for it whole, and leave out what is shown.
    const edgeAt = edge?.ts ? Date.parse(edge.ts) : NaN;
    setSeeking(true);
    try {
      const r = await api.get<Page>(url, {
        ...base,
        from: later && !isNaN(edgeAt) ? new Date(edgeAt).toISOString() : toApi(from),
        to: !later && !isNaN(edgeAt) ? new Date(edgeAt + 1).toISOString() : toApi(to),
        q,
        order: later ? "asc" : "desc",
        limit: 50,
      });
      if (live.current !== request) return false;
      const onPage = new Set(rows.map(keyOf));
      const m = r.items.find((e) => e.ts && !onPage.has(keyOf(e)));
      if (!m) return say(none);
      return await jump({ key: keyOf(m), ts: Date.parse(m.ts!) });
    } catch (e: any) {
      setMessage(`Recherche interrompue : ${e?.message ?? e}`);
      return false;
    } finally {
      setSeeking(false);
    }
  };

  // Arriving with a text to highlight, or from a finding: open where it is, not at the start of the case.
  const arrived = useRef("");
  const arriveKey = useRef<string | undefined>(undefined);
  const onArrive = async () => {
    if (arrive && !isNaN(Date.parse(arrive))) {
      const key = arriveKey.current;
      arriveKey.current = undefined;
      await jump({ key, ts: Date.parse(arrive) });
    } else if (needle && !filtering && !(cur && isHit(cur))) {
      if (!(await seek(1, true)) && !(await seek(-1, true))) setMessage(`Aucun événement de cette période ne contient « ${text} » dans son message.`);
    }
  };
  const latestArrive = useRef(onArrive);
  latestArrive.current = onArrive;
  useEffect(() => {
    const key = JSON.stringify([url, arrive, arrive ? "" : needle, filtering]);
    if (!fresh || arrived.current === key) return;
    arrived.current = key;
    void latestArrive.current();
  }, [url, arrive, needle, filtering, fresh]);

  // ---- keyboard
  const search = useRef<HTMLInputElement>(null);
  const toggleLanes = () => {
    localStorage.setItem("timeline:lanes", showLanes ? "0" : "1");
    setShowLanes(!showLanes);
  };
  /** Three times the period shown, around it: the way back after choosing too narrow a one. */
  const widen = () => {
    const [a, b] = [density.data?.from ? Date.parse(density.data.from) : NaN, density.data?.to ? Date.parse(density.data.to) : NaN];
    if (isNaN(a) || isNaN(b)) return;
    patch({ from: stamp(a - (b - a)), to: stamp(b + (b - a) + 999) });
  };
  const toggleDetail = () => {
    localStorage.setItem("timeline:detail", showDetail ? "0" : "1");
    setShowDetail(!showDetail);
  };
  const onKey = (e: KeyboardEvent) => {
    const t = e.target as HTMLElement;
    if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
    if (t.closest("input:not([type=checkbox]), select, textarea, dialog, [role=menu]")) return;
    const inList = !!t.closest("[role=listbox]");
    const arrows = inList || !t.closest(".detail");
    const keys: Record<string, (() => void) | false> = {
      j: () => go(at + 1),
      k: () => go(at - 1),
      ArrowDown: arrows && (() => go(at + 1)),
      ArrowUp: arrows && (() => go(at - 1)),
      Home: inList && (() => go(0)),
      End: inList && (() => go(rows.length - 1)),
      Enter: inList && (() => setOpen(true)),
      "/": () => search.current?.select(),
      n: () => void seek(e.shiftKey ? -1 : 1),
      i: toggleDetail,
      Escape: open && (() => setOpen(false)),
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

  const clear = () => patch({ q: "", mode: "", host: "", art: "", from: "", to: "", undated: "" });
  // What the keys and the "…" menu do, by its name.
  useCommands(() => ({
    title: "Timeline",
    items: [
      !!needle && !filtering && { label: `Occurrence suivante de « ${text} »`, keys: ["N"], run: () => void seek(1) },
      !!needle && !filtering && { label: `Occurrence précédente de « ${text} »`, keys: ["Maj", "N"], run: () => void seek(-1) },
      { label: showDetail ? "Replier le détail de l'événement" : "Afficher le détail de l'événement", keys: ["I"], run: toggleDetail },
      { label: showLanes ? "Replier l'activité par machine" : "Afficher l'activité par machine", run: toggleLanes },
      { label: desc ? "Plus anciens d'abord" : "Plus récents d'abord", run: () => patch({ order: desc ? "" : "desc" }) },
      !!(from || to) && { label: "Toute l'étendue des événements", run: () => patch({ from: "", to: "" }) },
      filtered && { label: "Effacer les filtres de la timeline", run: clear },
    ],
  }));
  const narrowed = (filtering && !!text) || !!art;
  const found_hits = hits.data ? `${hits.data.total_capped ? "plus de " : ""}${nf(Math.min(hits.data.total, 100000))}` : "";
  const counted =
    list.data &&
    `${list.data.total_capped ? "Plus de " : ""}${nf(Math.min(total, 100000))} événement${total > 1 ? "s" : ""}` +
      (needle && !filtering && hits.data ? `, ${found_hits} avec « ${text} »` : "");

  const said = message || (counted && `${counted}${total > depth ? `. Les ${nf(depth)} premiers se parcourent : resserrez la période pour aller plus loin.` : ""}`) || "";

  // Day headings and silences come from the rows of the page: nothing is asked of the server for them.
  const body: ReactNode[] = [];
  let day: string | null = null;
  rows.forEach((e, i) => {
    const d = e.ts ? utc(e.ts).slice(0, 10) : "";
    if (d !== day) {
      day = d;
      body.push(
        <div key={`d${i}`} className="f-group">
          {d ? dayFmt.format(Date.parse(e.ts!)) : "Sans date"}
          {d && <span className="count">UTC</span>}
        </div>,
      );
    }
    const prev = rows[i - 1] ?? list.data?.before;
    const gap = prev?.ts && e.ts ? Math.abs(Date.parse(e.ts) - Date.parse(prev.ts)) : 0;
    if (gap > SILENCE)
      body.push(
        <div key={`g${i}`} className="tl-gap">
          {gapLabel(gap)} sans événement{narrowed ? " pour ces filtres" : ""}
        </div>,
      );
    body.push(
      <div
        key={keyOf(e)}
        id={rowId(i)}
        role="option"
        aria-selected={i === at}
        className={`tl-row${i === at ? " current" : ""}${isHit(e) && !filtering ? " hit" : ""}`}
        onClick={() => {
          go(i);
          setOpen(true);
        }}
      >
        <span className="mono">
          {e.ts ? utc(e.ts).slice(11, 19) : "—"}
        </span>
        {merged && (
          <span className="ellipsis mono" title={e.hostname || e.collection_name}>
            {e.hostname || e.collection_name}
          </span>
        )}
        <span className="ellipsis muted c-wide" title={e.artifact}>
          {e.artifact}
        </span>
        <span className="ellipsis" title={e.message}>
          <Highlight text={e.message} q={q} />
        </span>
      </div>,
    );
  });

  return (
    <ValueActions value={{ caseId: scope.caseId ?? null, say: setMessage, highlight: (v) => patch({ q: v, mode: "" }, { stay: !filtering }) }}>
      <section className="pane timeline">
        {head}
        <div className="pane-bar filters">
          <form
            key={q}
            className="search"
            role="search"
            onSubmit={(e) => {
              e.preventDefault();
              patch({ q: search.current!.value.trim() }, { stay: !filtering });
              search.current!.blur();
            }}
          >
            <Icon n="search" />
            <input
              ref={search}
              className="mono"
              defaultValue={q}
              placeholder="IP, hash, compte, chemin…"
              aria-label="Rechercher dans les messages de la timeline"
              title="Cherche dans le message des événements, pas dans leurs champs"
              aria-keyshortcuts="/"
              onKeyDown={(e) => {
                if (e.key !== "Escape") return;
                e.currentTarget.value = q;
                e.currentTarget.blur();
              }}
            />
            {needle && !filtering && hits.data && <span className="muted num small">{found_hits}</span>}
            {q ? (
              <button type="button" className="ghost icon-btn" onClick={() => patch({ q: "" }, { stay: !filtering })} aria-label="Effacer la recherche">
                <Icon n="close" />
              </button>
            ) : (
              <kbd aria-hidden="true">/</kbd>
            )}
          </form>
          <div className="segmented" role="group" aria-label="Effet de la recherche">
            <button className={filtering ? "" : "on"} aria-pressed={!filtering} title="Garde les événements autour" onClick={() => filtering && around()}>
              Surligner
            </button>
            <button className={filtering ? "on" : ""} aria-pressed={filtering} title="Ne garde que les événements qui contiennent le texte" onClick={() => filtering || patch({ mode: "filter" })}>
              Filtrer
            </button>
          </div>
          {merged && hosts && hosts.length > 1 && (
            <select value={host} onChange={(e) => patch({ host: e.target.value })} aria-label="Machine">
              <option value="">Machine</option>
              {hosts.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.label}
                </option>
              ))}
            </select>
          )}
          <select value={art} onChange={(e) => patch({ art: e.target.value })} aria-label="Artefact">
            <option value="">Artefact{arts.data ? ` (${arts.data.length})` : ""}</option>
            {arts.data?.map((a) => (
              <option key={a.artifact} value={a.artifact}>
                {a.artifact} ({nf(a.count)})
              </option>
            ))}
          </select>
          <span className="tl-period">
            <input type="datetime-local" step={1} value={from} max={to || undefined} onChange={(e) => patch({ from: e.target.value })} aria-label="Début de la période (UTC)" title="Début de la période (UTC)" />
            <span className="muted" aria-hidden="true">
              →
            </span>
            <input type="datetime-local" step={1} value={to} min={from || undefined} onChange={(e) => patch({ to: e.target.value })} aria-label="Fin de la période (UTC)" title="Fin de la période (UTC)" />
            {(from || to) && (
              <>
                <button className="ghost small" onClick={widen} disabled={!density.data?.from} title="Montre trois fois la période, autour d'elle">
                  Élargir
                </button>
                <button className="ghost small" onClick={() => patch({ from: "", to: "" })} title="Retire la période : toute l'étendue des événements">
                  Toute l'étendue
                </button>
              </>
            )}
            {/* Kept with the period, so that it never wraps onto a line of its own. */}
            <Menu
              label="Affichage de la timeline"
              items={[
                { label: "Plus récents d'abord", checked: desc, onSelect: () => patch({ order: desc ? "" : "desc" }) },
                { label: "Événements sans date aussi", checked: undated, onSelect: () => patch({ undated: undated ? "" : "1" }) },
                { label: "Activité par machine", checked: showLanes, onSelect: toggleLanes },
                { label: "Détail à côté", checked: showDetail, onSelect: toggleDetail },
              ]}
            >
              <Icon n="more" />
            </Menu>
          </span>
          {filtered && (
            <button className="ghost" onClick={clear}>
              Effacer les filtres
            </button>
          )}
        </div>
        {showLanes && (
          <Lanes
            data={density.data}
            stale={density.data?.key !== window_}
            error={density.error}
            onRetry={density.reload}
            expected={merged ? (hosts?.length ?? 1) : 1}
            host={merged && host ? Number(host) : null}
            onHost={merged ? (id) => patch({ host: id ? String(id) : "" }) : undefined}
            cursor={cur?.ts ? { collection_id: cur.collection_id ?? scope.collectionId ?? 0, ts: Date.parse(cur.ts) } : null}
            onPeriod={(a, b) => patch({ from: stamp(a), to: stamp(b) })}
            onPoint={(ts) => void jump({ ts })}
          />
        )}
        <div className={`f-cols tl-cols${merged ? "" : " one-host"}`} aria-hidden="true">
          <span>Heure</span>
          {merged && <span>Machine</span>}
          <span className="c-wide">Artefact</span>
          <span>Événement</span>
        </div>
        <div
          ref={pager.anchor}
          className={`scroll tl-list${merged ? "" : " one-host"}${list.loading && rows.length > 0 ? " is-loading" : ""}`}
          role="listbox"
          tabIndex={0}
          aria-label="Événements"
          aria-activedescendant={at >= 0 ? rowId(at) : undefined}
          aria-busy={list.loading}
        >
          {list.error ? (
            <Empty title="La timeline n'a pas pu être chargée">
              <p>{list.error}</p>
              <button onClick={list.reload}>Réessayer</button>
            </Empty>
          ) : list.data && rows.length === 0 && !list.loading ? (
            <Empty title="Aucun événement pour ces filtres">
              <p>{filtered ? "Élargissez la période ou retirez un filtre." : "Aucune analyse n'a encore produit d'événement daté ici."}</p>
              {filtered && <button onClick={clear}>Effacer les filtres</button>}
            </Empty>
          ) : rows.length === 0 ? (
            <div className="skeleton" style={{ height: 25 * 16 }} aria-hidden="true" />
          ) : (
            body
          )}
        </div>
        {list.data && (
          <Pager total={Math.min(total, depth)} capped={list.data.total_capped || total > depth} offset={offset} limit={limit} onChange={turn} onLimit={(l) => { want.current = null; pager.setLimit(l); }} loading={list.loading} />
        )}
        <footer className="pane-foot">
          <span role="status" className="ellipsis" title={said || undefined}>
            {said}
          </span>
          <span className="keys spacer" aria-hidden="true">
            <kbd>J</kbd> <kbd>K</kbd> parcourir
            {searching && (
              <>
                <kbd>N</kbd> occurrence suivante
              </>
            )}
            <kbd>I</kbd> détail
          </span>
        </footer>
      </section>

      {cur && showDetail && (
        <section className="pane detail" data-open={open || undefined} aria-label="Détail de l'événement">
          <header className="pane-head">
            <span className="muted num" aria-hidden="true">
              {nf(offset + at + 1)} / {list.data?.total_capped ? "…" : nf(total)}
            </span>
            <button className="ghost icon-btn" disabled={at <= 0} onClick={() => go(at - 1)} aria-label="Précédent" title="Précédent (K)">
              <Icon n="up" />
            </button>
            <button className="ghost icon-btn" disabled={at >= rows.length - 1} onClick={() => go(at + 1)} aria-label="Suivant" title="Suivant (J)">
              <Icon n="down" />
            </button>
            <span className="spacer" />
            <button className="ghost icon-btn detail-close" onClick={() => setOpen(false)} aria-label="Revenir à la liste">
              <Icon n="close" />
            </button>
          </header>
          <div className="scroll">
            <p className="tl-message mono">
              <Highlight text={cur.message} q={q} />
            </p>
            <dl className="facts">
              <dt>Horodatage</dt>
              <dd className="mono">{cur.ts ? `${utc(cur.ts).replace("T", " ").replace("Z", "")} UTC` : "Sans date"}</dd>
              {merged && cur.collection_id && (
                <>
                  <dt>Machine</dt>
                  <dd>
                    <Link to={`/collections/${cur.collection_id}`} title={`Collecte ${cur.collection_name}`}>
                      {cur.hostname || cur.collection_name}
                    </Link>
                  </dd>
                </>
              )}
              <dt>Artefact</dt>
              <dd>
                {cur.artifact}
                {art !== cur.artifact && (
                  <button className="ghost small tl-only" onClick={() => patch({ art: cur.artifact })}>
                    Ne voir que lui
                  </button>
                )}
              </dd>
            </dl>
            <div className="detail-sec stack">
              <h3>Champs</h3>
              <Fields key={keyOf(cur)} data={cur.data} q={q} />
              <details>
                <summary>JSON brut</summary>
                <JsonView value={cur.data} />
              </details>
            </div>
          </div>
        </section>
      )}
    </ValueActions>
  );
}
