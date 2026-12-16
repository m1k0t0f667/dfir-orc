import { ReactNode, useEffect, useId, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { Finding, RuleSummary, SEVERITIES, Severity, Suppression } from "../types";
import { useWorkspace } from "../workspace";
import { DirUser, FindingDetail, RuleRef, SETTABLE, plural } from "./FindingDetail";
import { Icon } from "./icons";
import { SuppressDialog, SuppressionList } from "./Suppressions";
import { Empty, ErrorNote, Highlight, Modal, Pager, SevSign, engineLabel, fmtIso, sevLabel, triageLabel, useAction, useLoad, usePager } from "./ui";

/** Findings of one collection or of a whole case, with triage (ADR 0010). */
export type FindingScope = { collectionId: number; caseId?: number | null } | { caseId: number; collectionId?: undefined };

type StatusTab = "new" | "in_progress" | "true_positive" | "closed" | "all";
const STATUS_TABS: Record<StatusTab, { label: string; statuses: string[] }> = {
  new: { label: "À traiter", statuses: ["new"] },
  in_progress: { label: "En cours", statuses: ["in_progress"] },
  true_positive: { label: "Vrais positifs", statuses: ["true_positive"] },
  closed: { label: "Closes", statuses: ["false_positive", "benign", "suppressed"] },
  all: { label: "Toutes", statuses: ["all"] },
};
const MAX_RULES = 500; // limit of the summary route

const ruleKey = (r: RuleSummary) => JSON.stringify([r.engine, r.severity, r.rule]);

/** Time span shared by the period bars. Lone outliers are cut, so that one old file does not squash the incident. */
function periodOf(rules: RuleSummary[]): [number, number] | null {
  const serious = rules.filter((r) => r.severity === "critical" || r.severity === "high");
  const base = (serious.length >= 4 ? serious : rules).filter((r) => r.first && r.last);
  if (!base.length) return null;
  const sorted = (k: "first" | "last") => base.map((r) => Date.parse(r[k]!)).sort((a, b) => a - b);
  const cut = Math.floor(base.length / 10);
  const from = sorted("first")[cut];
  const to = sorted("last")[base.length - 1 - cut];
  const pad = Math.max((to - from) * 0.04, 30_000);
  return [from - pad, to + pad];
}

function Period({ r, span }: { r: RuleSummary; span: [number, number] | null }) {
  if (!span || !r.first || !r.last) return <span className="period" />;
  const pos = (t: string) => (Date.parse(t) - span[0]) / (span[1] - span[0]);
  const [a, b] = [pos(r.first), pos(r.last)];
  const left = Math.min(Math.max(a, 0), 0.98);
  const right = Math.max(Math.min(b, 1), left + 0.02);
  return (
    <span className="period" title={`Du ${fmtIso(r.first)} au ${fmtIso(r.last)} UTC`}>
      <i className={a < 0 || b > 1 ? "cut" : undefined} style={{ left: `${left * 100}%`, width: `${(right - left) * 100}%` }} />
    </span>
  );
}

const dayFmt = new Intl.DateTimeFormat("fr-FR", { day: "numeric", month: "short", timeZone: "UTC" });
function PeriodScale({ span }: { span: [number, number] | null }) {
  if (!span) return <span className="period-scale">Période</span>;
  const label = (t: number) => (span[1] - span[0] < 36e5 * 24 ? new Date(t).toISOString().slice(11, 16) : dayFmt.format(t));
  return (
    <span className="period-scale" title="De la première à la dernière occurrence de chaque règle (UTC)">
      <span>{label(span[0])}</span>
      <span>{label(span[1])}</span>
    </span>
  );
}

/** Groups consecutive items of one severity: both lists come sorted by severity. */
function bySeverity<T extends { severity: Severity }>(items: T[]) {
  const out: { severity: Severity; from: number; items: T[] }[] = [];
  items.forEach((x, i) => {
    const g = out[out.length - 1];
    if (g?.severity === x.severity) g.items.push(x);
    else out.push({ severity: x.severity, from: i, items: [x] });
  });
  return out;
}

export default function FindingsPanel({ scope, hosts, head }: { scope: FindingScope; hosts?: { id: number; label: string }[]; head: ReactNode }) {
  const { can } = useAuth();
  const workspace = useWorkspace();
  const [params, setParams] = useSearchParams();
  const param = (k: string) => params.get(k) ?? "";

  // The URL holds the filters: they survive a reload and can be shared.
  const list = param("view") === "list";
  const asked = param("st");
  const st: StatusTab = asked in STATUS_TABS ? (asked as StatusTab) : params.has("rule") ? "all" : "new";
  const sev = param("sev").split(",").filter((s): s is Severity => SEVERITIES.includes(s as Severity));
  const [engine, by, host, q, rule] = [param("engine"), param("by"), param("host"), param("q"), param("rule")];
  const filtered = !!(sev.length || engine || by || host || q || (list && rule));
  const filterKey = JSON.stringify([list, st, sev, engine, by, host, q, list && rule]);

  const patch = (changes: Record<string, string>) => {
    // Read the address bar, not the last render: two quick changes would otherwise undo each other.
    const next = new URLSearchParams(window.location.search);
    if (!next.has("st")) next.set("st", st);
    for (const [k, v] of Object.entries(changes)) v ? next.set(k, v) : next.delete(k);
    setParams(next, { replace: true });
  };
  const latestPatch = useRef(patch);
  latestPatch.current = patch;

  const path = scope.collectionId ? `/collections/${scope.collectionId}` : `/cases/${scope.caseId}`;
  const caseId = scope.caseId ?? null;
  const target = { collection_id: scope.collectionId ?? 0, case_id: scope.collectionId ? 0 : (scope.caseId ?? 0) };
  const common = { status: STATUS_TABS[st].statuses, assignee: by, collection_id: host, q };
  const filters = { ...common, engine, severity: sev };

  const pager = usePager("findings", 100, [path, filterKey]);
  const { offset, limit } = pager;
  const rules = useLoad(
    () => (list ? Promise.resolve(null) : api.get<RuleSummary[]>(`${path}/findings/summary`, filters)),
    [path, filterKey],
  );
  const found = useLoad(
    () => (list ? api.get<{ total: number; items: Finding[] }>(`${path}/findings`, { ...filters, rule, limit, offset }) : Promise.resolve(null)),
    [path, filterKey, limit, offset],
  );
  const masked = useLoad(() => api.get<Suppression[]>("/suppressions", { case_id: caseId ?? undefined }), [caseId]);
  const users = useLoad(() => api.get<DirUser[]>("/users/directory"), []);

  const ruleRows = (!list && rules.data) || [];
  const findingRows = (list && found.data?.items) || [];
  const count = list ? findingRows.length : ruleRows.length;
  const source = list ? found : rules;

  // ---- current row. After a triage the row leaves the list: the next one takes its place.
  const [picked, setPicked] = useState<string | number | null>(null);
  const [open, setOpen] = useState(false);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [message, setMessage] = useState("");
  const lastIndex = useRef(0);
  const [prevFilters, setPrevFilters] = useState(filterKey);
  if (prevFilters !== filterKey) {
    setPrevFilters(filterKey);
    setSelected(new Set());
    setMessage("");
  }
  const found_at = list
    ? findingRows.findIndex((f) => f.id === picked)
    : ruleRows.findIndex((r) => (picked === null ? r.rule === rule : ruleKey(r) === picked));
  const at = found_at >= 0 ? found_at : Math.min(picked === null ? 0 : lastIndex.current, count - 1);
  useEffect(() => {
    if (at >= 0) lastIndex.current = at;
  }, [at]);
  useEffect(() => {
    lastIndex.current = 0;
  }, [filterKey, offset]);
  const curRule = ruleRows[at];
  const curFinding = findingRows[at];
  const missing = !list && !!rule && picked === null && !!rules.data && !rules.loading && found_at < 0;

  const uid = useId();
  const rowId = (i: number) => `${uid}row${i}`;
  useEffect(() => {
    if (at >= 0) document.getElementById(`${uid}row${at}`)?.scrollIntoView({ block: "nearest" });
  }, [at, uid]);
  const go = (i: number) => {
    const n = Math.min(Math.max(i, 0), count - 1);
    if (n >= 0) setPicked(list ? findingRows[n].id : ruleKey(ruleRows[n]));
  };
  // Written once the reader stops: holding J must not flood the history API.
  const toWrite = !list && picked !== null ? curRule?.rule : undefined;
  useEffect(() => {
    if (!toWrite) return;
    const t = window.setTimeout(() => latestPatch.current({ rule: toWrite }), 300);
    return () => window.clearTimeout(t);
  }, [toWrite]);

  // ---- actions
  const act = useAction();
  const [masking, setMasking] = useState<{ r: RuleRef; host: string } | null>(null);
  const [showMasked, setShowMasked] = useState(false);
  const reload = () => {
    source.reload();
    masked.reload();
    workspace.reload();
  };
  const done = (text: string) => {
    setMessage(text);
    reload();
  };
  const toggle = (id: number) =>
    setSelected((s) => {
      const n = new Set(s);
      if (!n.delete(id)) n.add(id);
      return n;
    });
  const bulk = (status: string) =>
    act.run(() => api.post<{ updated: number }>("/findings/triage", { finding_ids: [...selected], ...target, status })).then((r) => {
      if (!r) return;
      done(`${plural(selected.size, "détection")} : ${triageLabel[status]}.`);
      setSelected(new Set());
    });
  const clear = () => patch({ sev: "", engine: "", by: "", host: "", q: "", ...(list ? { rule: "" } : {}) });

  // ---- keyboard
  const search = useRef<HTMLInputElement>(null);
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
      End: inList && (() => go(count - 1)),
      Enter: inList && (() => setOpen(true)),
      "/": () => search.current?.select(),
      x: list && can("findings.triage") && !!curFinding && (() => toggle(curFinding.id)),
      " ": inList && list && can("findings.triage") && !!curFinding && (() => toggle(curFinding.id)),
      Escape: open ? () => setOpen(false) : selected.size > 0 && (() => setSelected(new Set())),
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

  const span = periodOf(ruleRows);
  const showHost = !scope.collectionId;
  const showStatus = st === "closed" || st === "all";
  const total = list ? found.data?.total : rules.data?.length;
  const allChecked = findingRows.length > 0 && findingRows.every((f) => selected.has(f.id));
  const shape = `${list ? "by-finding" : "by-rule"}${showHost ? "" : " one-host"}`;
  const row = (i: number, isSelected: boolean) => ({
    id: rowId(i),
    role: "option",
    "aria-selected": isSelected,
    className: `f-row${i === at ? " current" : ""}`,
  });

  return (
    <>
      <section className="pane findings">
        {head}
        <div className="pane-bar">
          <div className="tabs" role="group" aria-label="Statut de tri">
            {(Object.keys(STATUS_TABS) as StatusTab[]).map((t) => (
              <button key={t} className={t === st ? "on" : ""} aria-pressed={t === st} onClick={() => patch({ st: t })}>
                {STATUS_TABS[t].label}
                {t === st && total !== undefined && <span className="count">{total.toLocaleString("fr-FR")}</span>}
              </button>
            ))}
          </div>
          <div className="segmented spacer" role="group" aria-label="Affichage">
            <button className={list ? "" : "on"} aria-pressed={!list} onClick={() => list && (setPicked(null), patch({ view: "" }))}>
              Par règle
            </button>
            <button className={list ? "on" : ""} aria-pressed={list} onClick={() => list || (setPicked(null), patch({ view: "list", rule: "" }))}>
              Une par une
            </button>
          </div>
        </div>
        {selected.size > 0 ? (
          <div className="pane-bar filters" role="group" aria-label="Trier la sélection">
            <b className="nowrap">{plural(selected.size, "sélectionnée")}</b>
            {SETTABLE.map((s) => (
              <button key={s} disabled={act.busy} onClick={() => bulk(s)}>
                {triageLabel[s]}
              </button>
            ))}
            <button className="ghost spacer" onClick={() => setSelected(new Set())}>
              Désélectionner
            </button>
          </div>
        ) : (
          <div className="pane-bar filters">
            <form
              key={q}
              className="search"
              role="search"
              onSubmit={(e) => {
                e.preventDefault();
                patch({ q: search.current!.value.trim() });
                search.current!.blur();
              }}
            >
              <Icon n="search" />
              <input
                ref={search}
                defaultValue={q}
                placeholder="Règle, cible, contenu"
                aria-label="Rechercher dans les détections"
                aria-keyshortcuts="/"
                onKeyDown={(e) => {
                  if (e.key !== "Escape") return;
                  e.currentTarget.value = q;
                  e.currentTarget.blur();
                }}
              />
              {q ? (
                <button type="button" className="ghost icon-btn" onClick={() => patch({ q: "" })} aria-label="Effacer la recherche">
                  <Icon n="close" />
                </button>
              ) : (
                <kbd aria-hidden="true">/</kbd>
              )}
            </form>
            <div className="sev-filter" role="group" aria-label="Sévérités">
              {SEVERITIES.map((s) => (
                <button
                  key={s}
                  className="ghost icon-btn"
                  aria-pressed={sev.includes(s)}
                  title={sevLabel[s]}
                  onClick={() => patch({ sev: SEVERITIES.filter((x) => sev.includes(x) !== (x === s)).join(",") })}
                >
                  <SevSign s={s} />
                </button>
              ))}
            </div>
            <select value={engine} onChange={(e) => patch({ engine: e.target.value })} aria-label="Moteur">
              <option value="">Moteur</option>
              {Object.entries(engineLabel)
                .filter(([k]) => k !== "timeline")
                .map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
            </select>
            <select value={by} onChange={(e) => patch({ by: e.target.value })} aria-label="Analyste">
              <option value="">Analyste</option>
              <option value="me">Attribuées à moi</option>
              <option value="none">Non attribuées</option>
              {users.data?.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.username}
                </option>
              ))}
            </select>
            {hosts && hosts.length > 1 && (
              <select value={host} onChange={(e) => patch({ host: e.target.value })} aria-label="Machine">
                <option value="">Machine</option>
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.label}
                  </option>
                ))}
              </select>
            )}
            {filtered && (
              <button className="ghost" onClick={clear}>
                Effacer les filtres
              </button>
            )}
          </div>
        )}
        {list && rule && (
          <div className="pane-bar">
            <span className="badge ellipsis" title={rule}>
              <span className="ellipsis">Règle : {rule}</span>
              <button className="ghost" onClick={() => patch({ rule: "" })} aria-label="Retirer le filtre de règle">
                <Icon n="close" />
              </button>
            </span>
          </div>
        )}
        <ErrorNote error={act.error} />
        <div className={`f-cols ${shape}`} aria-hidden={!list}>
          {list && can("findings.triage") && (
            <input
              type="checkbox"
              aria-label="Tout sélectionner sur cette page"
              checked={allChecked}
              onChange={() => setSelected(allChecked ? new Set() : new Set(findingRows.map((f) => f.id)))}
            />
          )}
          <span />
          {list ? (
            <>
              <span>Horodatage (UTC)</span>
              <span>Règle</span>
              <span className="c-wide">Cible</span>
              {showHost && <span className="c-wide">Machine</span>}
              <span className="c-mid">{showStatus ? "Tri" : "Analyste"}</span>
            </>
          ) : (
            <>
              <span>Règle</span>
              <span className="c-wide">Moteur</span>
              <span className="c-mid">
                <PeriodScale span={span} />
              </span>
              {showHost && <span className="num c-wide">Machines</span>}
              <span className="num">Nb</span>
            </>
          )}
        </div>
        <div
          ref={pager.anchor}
          className={`scroll f-list ${shape}${source.loading && count > 0 ? " is-loading" : ""}`}
          role="listbox"
          tabIndex={0}
          aria-label={list ? "Détections" : "Règles"}
          aria-multiselectable={list || undefined}
          aria-activedescendant={at >= 0 ? rowId(at) : undefined}
          aria-busy={source.loading}
        >
          {source.error ? (
            <Empty title="Les détections n'ont pas pu être chargées">
              <p>{source.error}</p>
              <button onClick={source.reload}>Réessayer</button>
            </Empty>
          ) : source.data && count === 0 && !source.loading ? (
            <Empty title={filtered ? "Rien pour ces filtres" : st === "new" ? "Rien à traiter" : "Aucune détection ici"}>
              <p>
                {filtered
                  ? `Aucune détection « ${STATUS_TABS[st].label.toLowerCase()} » ne correspond.`
                  : st === "new"
                    ? "Les détections trouvées ont toutes été triées, ou aucune analyse n'en a encore produit."
                    : `Aucune détection n'a ce statut : « ${STATUS_TABS[st].label.toLowerCase()} ».`}
              </p>
              <div className="row">
                {filtered && <button onClick={clear}>Effacer les filtres</button>}
                {st !== "all" && <button onClick={() => patch({ st: "all" })}>Chercher dans tous les statuts</button>}
              </div>
            </Empty>
          ) : count === 0 ? (
            <div className="skeleton" style={{ height: 32 * 12 }} aria-hidden="true" />
          ) : list ? (
            bySeverity(findingRows).map((g) => (
              <div key={g.from} role="group" aria-label={sevLabel[g.severity]}>
                <div className="f-group" aria-hidden="true">
                  <SevSign s={g.severity} />
                  {sevLabel[g.severity]}
                </div>
                {g.items.map((f, n) => {
                  const i = g.from + n;
                  return (
                    <div
                      key={f.id}
                      {...row(i, selected.has(f.id))}
                      onClick={() => {
                        go(i);
                        setOpen(true);
                      }}
                    >
                      {can("findings.triage") && (
                        <input
                          type="checkbox"
                          tabIndex={-1}
                          aria-hidden="true"
                          checked={selected.has(f.id)}
                          onClick={(e) => e.stopPropagation()}
                          onChange={() => toggle(f.id)}
                        />
                      )}
                      <SevSign s={f.severity} />
                      <span className="mono nowrap">{fmtIso(f.ts)}</span>
                      <span className="ellipsis" title={f.rule_title}>
                        <Highlight text={f.rule_title} q={q} />
                      </span>
                      <span className="ellipsis mono c-wide" title={f.target}>
                        <Highlight text={f.target} q={q} />
                      </span>
                      {showHost && <span className="ellipsis c-wide">{f.collection_host || f.collection_name}</span>}
                      <span className="ellipsis c-mid muted" title={f.triage_note || undefined}>
                        {[showStatus && triageLabel[f.triage_status], f.assignee].filter(Boolean).join(", ")}
                      </span>
                    </div>
                  );
                })}
              </div>
            ))
          ) : (
            bySeverity(ruleRows).map((g) => (
              <div key={g.severity} role="group" aria-label={sevLabel[g.severity]}>
                <div className="f-group" aria-hidden="true">
                  <SevSign s={g.severity} />
                  {sevLabel[g.severity]}
                  <span className="count">
                    {plural(g.items.length, "règle")}, {plural(g.items.reduce((a, r) => a + r.count, 0), "détection")}
                  </span>
                </div>
                {g.items.map((r, n) => {
                  const i = g.from + n;
                  return (
                    <div
                      key={ruleKey(r)}
                      {...row(i, i === at)}
                      onClick={() => {
                        go(i);
                        setOpen(true);
                      }}
                    >
                      <SevSign s={r.severity} />
                      <span className="ellipsis" title={r.rule}>
                        <Highlight text={r.rule} q={q} />
                      </span>
                      <span className="ellipsis c-wide muted">{engineLabel[r.engine] ?? r.engine}</span>
                      <span className="c-mid">
                        <Period r={r} span={span} />
                      </span>
                      {showHost && <span className="num c-wide muted">{r.hosts}</span>}
                      <span className="num">{r.count.toLocaleString("fr-FR")}</span>
                    </div>
                  );
                })}
              </div>
            ))
          )}
        </div>
        {list && found.data && (
          <Pager total={found.data.total} offset={offset} limit={limit} onChange={pager.go} onLimit={pager.setLimit} loading={found.loading} />
        )}
        <footer className="pane-foot">
          <span role="status" className="ellipsis" title={message || undefined}>
            {message ||
              (missing && `Règle « ${rule} » introuvable avec ces filtres.`) ||
              (ruleRows.length >= MAX_RULES && `${MAX_RULES} premières règles affichées : affinez les filtres pour voir les autres.`)}
          </span>
          {!message && !missing && (
            <span className="keys" aria-hidden="true">
              <kbd>J</kbd> <kbd>K</kbd> parcourir
              {list && can("findings.triage") && (
                <>
                  <kbd>X</kbd> sélectionner
                </>
              )}
            </span>
          )}
          <button className="ghost small spacer" onClick={() => setShowMasked(true)}>
            Règles masquées{masked.data && ` (${masked.data.length})`}
          </button>
        </footer>
      </section>

      {(curRule || curFinding) && (
        <FindingDetail
          rule={
            curFinding
              ? { rule: curFinding.rule_title, engine: curFinding.engine, severity: curFinding.severity }
              : { rule: curRule.rule, engine: curRule.engine, severity: curRule.severity, summary: curRule }
          }
          finding={curFinding}
          path={path}
          filters={common}
          target={target}
          q={q}
          users={users.data ?? []}
          position={`${(offset * Number(list) + at + 1).toLocaleString("fr-FR")} / ${(total ?? 0).toLocaleString("fr-FR")}`}
          open={open}
          onPrev={at > 0 ? () => go(at - 1) : undefined}
          onNext={at < count - 1 ? () => go(at + 1) : undefined}
          onClose={() => setOpen(false)}
          onDone={done}
          onMask={(h) => setMasking({ r: curFinding ? { rule: curFinding.rule_title, engine: curFinding.engine, severity: curFinding.severity } : curRule, host: h })}
          onList={list ? undefined : () => (setPicked(null), patch({ view: "list", rule: curRule.rule }))}
        />
      )}
      {showMasked && (
        <Modal title="Règles masquées" wide onClose={() => setShowMasked(false)}>
          <SuppressionList items={masked.data ?? []} onChange={reload} />
        </Modal>
      )}
      {masking && (
        <SuppressDialog
          r={masking.r}
          caseId={caseId}
          host={masking.host}
          onClose={() => setMasking(null)}
          onDone={() => {
            setMasking(null);
            done(`Règle « ${masking.r.rule} » masquée.`);
          }}
        />
      )}
    </>
  );
}
