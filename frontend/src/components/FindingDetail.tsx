import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useCan } from "../workspace";
import { Finding, RuleSummary, TriageStatus } from "../types";
import { Icon } from "./icons";
import { Menu } from "./Menu";
import { ErrorNote, Highlight, JsonView, Pager, SevSign, engineLabel, fmtIso, sevLabel, triageLabel, useAction, useLoad, useSettled } from "./ui";

export type DirUser = { id: number; username: string };
/** What identifies a rule in a list; the figures are only known when listing by rule. */
export type RuleRef = Pick<RuleSummary, "rule" | "engine" | "severity"> & { summary?: RuleSummary };

export const SETTABLE: TriageStatus[] = ["new", "in_progress", "true_positive", "false_positive", "benign"];
const OCCURRENCES = 50;
const MAX_FIELDS = 80;

export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("fr-FR")} ${n > 1 ? many : one}`;

/** Flattens an evidence object into "a.b.c" / value lines. */
function fields(value: unknown, path = "", out: [string, string][] = []): [string, string][] {
  if (value === null || value === undefined || value === "") return out;
  if (Array.isArray(value) && value.every((v) => typeof v !== "object")) out.push([path, value.join(", ")]);
  else if (typeof value === "object") for (const [k, v] of Object.entries(value)) fields(v, path ? `${path}.${k}` : k, out);
  else out.push([path || "valeur", String(value)]);
  return out;
}

function Evidence({ f, q }: { f: Finding; q: string }) {
  const all = fields(f.data);
  const proc = (f.data as { process?: { node?: number } } | null)?.process;
  return (
    <>
      <dl className="facts">
        <dt>Horodatage</dt>
        <dd className="mono">{f.ts ? `${fmtIso(f.ts)} UTC` : "—"}</dd>
        <dt>Machine</dt>
        <dd>
          <Link to={`/collections/${f.collection_id}`} title={`Collecte ${f.collection_name}`}>
            {f.host || f.collection_host || f.collection_name}
          </Link>
        </dd>
        {f.engine === "processes" && typeof proc?.node === "number" && (
          <>
            <dt>Processus</dt>
            <dd>
              <Link to={`/collections/${f.collection_id}?tab=processes&node=${proc.node}`}>Voir dans l'arbre des processus</Link>
            </dd>
          </>
        )}
        <dt>Cible</dt>
        <dd className="mono">{f.target ? <Highlight text={f.target} q={q} /> : "—"}</dd>
        {f.rule_id && (
          <>
            <dt>Identifiant</dt>
            <dd className="mono">{f.rule_id}</dd>
          </>
        )}
        {(f.triage_status !== "new" || f.assignee) && (
          <>
            <dt>Tri</dt>
            <dd>
              {triageLabel[f.triage_status] ?? f.triage_status}
              {f.assignee && `, attribuée à ${f.assignee}`}
              {f.triage_updated_at && (
                <div className="muted small">
                  {fmtIso(f.triage_updated_at)} UTC, par {f.triage_updated_by || "—"}
                </div>
              )}
            </dd>
          </>
        )}
        {f.triage_note && (
          <>
            <dt>Commentaire</dt>
            <dd className="pre-line">{f.triage_note}</dd>
          </>
        )}
      </dl>
      {all.length > 0 && (
        <dl className="evidence">
          {all.slice(0, MAX_FIELDS).map(([k, v], i) => (
            <div key={i}>
              <dt>{k}</dt>
              <dd>
                <Highlight text={v} q={q} />
              </dd>
            </div>
          ))}
        </dl>
      )}
      <details>
        <summary>
          JSON brut
          {all.length > MAX_FIELDS && ` (${all.length - MAX_FIELDS} champs de plus)`}
        </summary>
        <JsonView value={f.data} />
      </details>
    </>
  );
}

/**
 * Triage form. A rule-wide change replaces the status of every finding of the
 * rule, filtered out or already triaged ones included: the button says how many
 * before anything is sent.
 */
function Triage({
  rule,
  finding,
  wide,
  target,
  users,
  onDone,
}: {
  rule: RuleRef;
  finding: Finding | null;
  wide: boolean;
  /** Where a rule-wide change applies. */
  target: { collection_id: number; case_id: number };
  users: DirUser[];
  onDone: (message: string) => void;
}) {
  const one = wide ? null : finding;
  const initial = {
    status: one && one.triage_status !== "suppressed" ? one.triage_status : null,
    assignee: one ? (one.assignee_id ?? 0) : -1,
    note: one?.triage_note ?? "",
  };
  const [status, setStatus] = useState<TriageStatus | null>(initial.status);
  const [assignee, setAssignee] = useState(initial.assignee);
  const [note, setNote] = useState(initial.note);
  const act = useAction();
  const changed = status !== initial.status || assignee !== initial.assignee || note !== initial.note;

  // Counted only once something is chosen, so browsing the list stays light.
  const path = target.case_id ? `/cases/${target.case_id}` : `/collections/${target.collection_id}`;
  const scale = useLoad(async () => {
    if (!wide || !changed) return null;
    const count = (s: string) =>
      api.get<{ total: number }>(`${path}/findings`, { rule: rule.rule, engine: rule.engine, status: [s], limit: 1 }).then((r) => r.total);
    const [all, fresh] = await Promise.all([count("all"), count("new")]);
    return { all, triaged: all - fresh };
  }, [wide, changed, path, rule.rule, rule.engine]);
  const n = wide ? scale.data?.all : 1;

  const save = () =>
    act
      .run(() =>
        api.post<{ updated: number }>("/findings/triage", {
          ...(one
            ? { finding_ids: [one.id], ...target }
            : { rule: { engine: rule.engine, rule_title: rule.rule, ...target } }),
          status: status !== initial.status ? (status ?? undefined) : undefined,
          assignee_id: assignee !== initial.assignee ? assignee : undefined,
          note: note !== initial.note ? note : undefined,
        }),
      )
      .then((r) => {
        if (!r) return;
        const what = [
          status !== initial.status && status && triageLabel[status],
          assignee !== initial.assignee && (assignee ? `attribuée à ${users.find((u) => u.id === assignee)?.username}` : "sans analyste"),
          note !== initial.note && "commentaire enregistré",
        ].filter(Boolean);
        onDone(`${plural(n ?? r.updated, "détection")} de « ${rule.rule} » : ${what.join(", ")}.`);
      });

  return (
    <div className="triage-form">
      {one?.triage_status === "suppressed" && <p className="muted small">Masquée avec sa règle. Choisir un statut la qualifie individuellement.</p>}
      <div className="triage-status" role="group" aria-label="Statut">
        {SETTABLE.map((s) => (
          <button key={s} type="button" className={status === s ? "on" : ""} aria-pressed={status === s} onClick={() => setStatus(status === s ? initial.status : s)}>
            {triageLabel[s]}
          </button>
        ))}
      </div>
      <select value={assignee} onChange={(e) => setAssignee(Number(e.target.value))} aria-label="Attribuer à">
        {wide && <option value={-1}>Analyste : ne pas changer</option>}
        <option value={0}>{wide ? "Retirer l'analyste" : "Non attribuée"}</option>
        {users.map((u) => (
          <option key={u.id} value={u.id}>
            {u.username}
          </option>
        ))}
      </select>
      <textarea
        rows={1}
        value={note}
        onChange={(e) => setNote(e.target.value)}
        aria-label="Commentaire"
        placeholder={wide ? "Commentaire (remplace les commentaires existants)" : "Commentaire"}
      />
      {wide && changed && !!scale.data?.triaged && (
        <p className="small triage-warn">
          {plural(scale.data.triaged, "est déjà triée ou masquée", "sont déjà triées ou masquées")} : {scale.data.triaged > 1 ? "leur" : "son"} tri
          sera remplacé.
        </p>
      )}
      <ErrorNote error={act.error ?? scale.error} />
      <button className="primary" disabled={!changed || act.busy || n === undefined} onClick={save}>
        {!changed || n === undefined ? "Appliquer" : `Appliquer à ${plural(n, "détection")}`}
      </button>
    </div>
  );
}

/** Right-hand panel: the rule, its occurrences, the evidence, and the triage. */
export function FindingDetail({
  rule,
  finding,
  path,
  filters,
  target,
  q,
  users,
  position,
  open,
  onPrev,
  onNext,
  onClose,
  onDone,
  onMask,
  onList,
}: {
  rule: RuleRef;
  /** Set when the list shows findings; otherwise the occurrences of the rule are loaded. */
  finding?: Finding;
  path: string;
  filters: Record<string, string | string[] | undefined>;
  target: { collection_id: number; case_id: number };
  q: string;
  users: DirUser[];
  position: string;
  /** Small screens: the panel covers the list. */
  open: boolean;
  onPrev?: () => void;
  onNext?: () => void;
  onClose: () => void;
  onDone: (message: string) => void;
  onMask: (host: string) => void;
  onList?: () => void;
}) {
  const can = useCan();
  const key = JSON.stringify([rule.engine, rule.severity, rule.rule, filters]);
  const settled = useSettled(key, 90);
  const [saved, setSaved] = useState(0);
  const [view, setView] = useState({ key, offset: 0, at: 0, wide: !finding && (rule.summary?.count ?? 1) > 1 });
  if (view.key !== key) setView({ key, offset: 0, at: 0, wide: !finding && (rule.summary?.count ?? 1) > 1 });
  const occ = useLoad(async () => {
    if (finding || settled !== key) return null;
    const r = await api.get<{ total: number; items: Finding[] }>(`${path}/findings`, {
      ...filters,
      rule: rule.rule,
      engine: rule.engine,
      severity: [rule.severity],
      sort: "time",
      limit: OCCURRENCES,
      offset: view.offset,
    });
    return { ...r, key };
  }, [finding?.id, settled, key, view.offset, saved]);
  const loaded = occ.data?.key === key ? occ.data : null;
  const current = finding ?? loaded?.items[Math.min(view.at, loaded.items.length - 1)] ?? null;
  const s = rule.summary;

  return (
    <section className="pane detail" data-open={open || undefined} aria-label="Détail de la détection">
      <header className="pane-head">
        <span className="muted num" aria-hidden="true">
          {position}
        </span>
        <button className="ghost icon-btn" disabled={!onPrev} onClick={onPrev} aria-label="Précédente" title="Précédente (K)">
          <Icon n="up" />
        </button>
        <button className="ghost icon-btn" disabled={!onNext} onClick={onNext} aria-label="Suivante" title="Suivante (J)">
          <Icon n="down" />
        </button>
        <span className="spacer" />
        {can("findings.triage") && (
          <Menu label="Actions de la règle" items={[{ label: "Masquer cette règle…", onSelect: () => onMask(current?.host ?? "") }]}>
            <Icon n="more" />
          </Menu>
        )}
        <button className="ghost icon-btn detail-close" onClick={onClose} aria-label="Revenir à la liste">
          <Icon n="close" />
        </button>
      </header>
      <div className="scroll">
        <div className="detail-title">
          <SevSign s={rule.severity} />
          <h2>
            <Highlight text={rule.rule} q={q} />
          </h2>
        </div>
        <p className="muted">
          Sévérité {sevLabel[rule.severity].toLowerCase()}, {engineLabel[rule.engine] ?? rule.engine}
          {s && s.hosts > 0 && `, ${plural(s.hosts, "machine")}`}
        </p>
        {!finding && (
          <>
            <div className="detail-sec">
              <h3>Occurrences</h3>
              <span className="count">{(loaded?.total ?? s?.count ?? 0).toLocaleString("fr-FR")}</span>
              {onList && (
                <button className="ghost small spacer" onClick={onList}>
                  Voir en liste
                </button>
              )}
            </div>
            <ErrorNote error={occ.error} />
            {!loaded && !occ.error && <div className="skeleton" style={{ height: Math.min(s?.count ?? 1, 7) * 25 }} aria-hidden="true" />}
            {loaded && (
              <div className="occurrences" tabIndex={-1}>
                {loaded.items.map((f, i) => (
                  <button key={f.id} className={f.id === current?.id ? "on" : ""} aria-pressed={f.id === current?.id} onClick={() => setView({ ...view, at: i })}>
                    <span className="mono">{fmtIso(f.ts)}</span>
                    <span className="ellipsis">{f.collection_host || f.host || f.collection_name}</span>
                    {f.triage_status !== "new" && <span className="muted small spacer">{triageLabel[f.triage_status]}</span>}
                  </button>
                ))}
              </div>
            )}
            {loaded && loaded.total > OCCURRENCES && (
              <Pager compact total={loaded.total} offset={view.offset} limit={OCCURRENCES} onChange={(offset) => setView({ ...view, offset, at: 0 })} />
            )}
          </>
        )}
        {current && (
          <div className="detail-sec stack">
            <Evidence key={current.id} f={current} q={q} />
          </div>
        )}
      </div>
      {can("findings.triage") && (
        <footer className="triage">
          <div className="segmented" role="group" aria-label="Portée du tri">
            <button className={view.wide ? "on" : ""} aria-pressed={view.wide} onClick={() => setView({ ...view, wide: true })}>
              Toute la règle
            </button>
            <button className={view.wide ? "" : "on"} aria-pressed={!view.wide} onClick={() => setView({ ...view, wide: false })}>
              Cette détection
            </button>
          </div>
          {(view.wide || current) && (
            <Triage
              key={view.wide ? `${key} ${saved}` : `${current!.id} ${current!.triage_updated_at}`}
              rule={rule}
              finding={current}
              wide={view.wide}
              target={target}
              users={users}
              onDone={(m) => {
                setSaved(saved + 1);
                onDone(m);
              }}
            />
          )}
        </footer>
      )}
    </section>
  );
}
