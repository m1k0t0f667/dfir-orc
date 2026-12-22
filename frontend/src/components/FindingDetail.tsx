import { Ref, useId, useImperativeHandle, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api";
import { useCan } from "../workspace";
import { Finding, RuleSummary, TriageStatus } from "../types";
import { Icon } from "./icons";
import { Menu } from "./Menu";
import { timelineLink } from "./Timeline";
import { ErrorNote, Highlight, JsonView, Pager, SevSign, engineLabel, fmtIso, sevLabel, triageLabel, useLoad, useSettled } from "./ui";
import { Fields, ValueActions, ValueMenu } from "./Values";

export type DirUser = { id: number; username: string };
/** What identifies a rule in a list; the figures are only known when listing by rule. */
export type RuleRef = Pick<RuleSummary, "rule" | "engine" | "severity"> & { summary?: RuleSummary };

export const SETTABLE: TriageStatus[] = ["new", "in_progress", "true_positive", "false_positive", "benign"];
const OCCURRENCES = 50;

export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("fr-FR")} ${n > 1 ? many : one}`;

/** Where the target of a finding is looked for across the case. */
const pivotLink = (caseId: number | null, f: Finding) => (caseId && f.target ? `/cases/${caseId}?tab=pivot&q=${encodeURIComponent(f.target)}` : null);

function Evidence({ f, q, caseId }: { f: Finding; q: string; caseId: number | null }) {
  const pivot = pivotLink(caseId, f);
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
        <dd className="mono">{f.target ? <ValueMenu value={f.target} q={q} /> : "—"}</dd>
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
      <div className="row">
        <Link className="btn small" to={timelineLink(caseId, f)} aria-keyshortcuts="T">
          {f.ts ? "Timeline autour" : "Timeline de la machine"} <kbd aria-hidden="true">T</kbd>
        </Link>
        {pivot && (
          <Link className="btn small" to={pivot} aria-keyshortcuts="P">
            Pivoter sur la cible <kbd aria-hidden="true">P</kbd>
          </Link>
        )}
      </div>
      <Fields data={f.data} q={q} />
      <details>
        <summary>JSON brut</summary>
        <JsonView value={f.data} />
      </details>
    </>
  );
}

/** What a triage changes: any of the three. */
export type TriageChange = { status?: TriageStatus; assignee_id?: number; note?: string };
/** What the keyboard asks of the open detail. */
export type DetailHandle = { status: (s: TriageStatus) => void; assign: () => void; mask: () => void; timeline: () => void; pivot: () => void };
export const TRIAGE_KEYS: Partial<Record<TriageStatus, string>> = { true_positive: "V", false_positive: "F", benign: "B", in_progress: "E" };

/**
 * Triage of what the panel shows: one finding, or the occurrences of the rule
 * that the list counts. A status or an analyst applies at once and can be
 * undone; only the comment waits for its button.
 */
function Triage({
  finding,
  wide,
  users,
  busy,
  assignId,
  apply,
}: {
  /** The finding triaged, or null for several. */
  finding: Finding | null;
  wide: boolean;
  users: DirUser[];
  busy: boolean;
  assignId: string;
  apply: (change: TriageChange) => Promise<boolean>;
}) {
  const saved = finding?.triage_note ?? "";
  const [note, setNote] = useState(saved);
  const status = finding && finding.triage_status !== "suppressed" ? finding.triage_status : null;
  const who = finding?.assignee_id ?? 0;
  const saveNote = () => note !== saved && apply({ note });

  return (
    <div className="triage-form">
      {finding?.triage_status === "suppressed" && <p className="muted small">Masquée avec sa règle. Choisir un statut la qualifie individuellement.</p>}
      <div className="triage-status" role="group" aria-label="Statut">
        {SETTABLE.map((s) => (
          <button
            key={s}
            type="button"
            className={status === s ? "on" : ""}
            aria-pressed={status === s}
            aria-keyshortcuts={TRIAGE_KEYS[s]}
            onClick={() => status !== s && apply({ status: s })}
          >
            {triageLabel[s]}
            {TRIAGE_KEYS[s] && <kbd aria-hidden="true">{TRIAGE_KEYS[s]}</kbd>}
          </button>
        ))}
      </div>
      <Menu
        id={assignId}
        label="Attribuer à un analyste"
        className="triage-assign"
        align="start"
        items={[
          { label: finding ? "Non attribuée" : "Retirer l'analyste", checked: finding ? who === 0 : undefined, onSelect: () => apply({ assignee_id: 0 }) },
          "separator",
          ...users.map((u) => ({ label: u.username, checked: finding ? who === u.id : undefined, onSelect: () => apply({ assignee_id: u.id }) })),
        ]}
      >
        <span className="ellipsis">{finding?.assignee ? `Attribuée à ${finding.assignee}` : "Attribuer…"}</span>
        <kbd aria-hidden="true">A</kbd>
      </Menu>
      <div className="triage-note">
        <textarea
          rows={1}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) saveNote();
          }}
          aria-label="Commentaire"
          placeholder={wide ? "Commentaire (remplace les commentaires existants)" : "Commentaire"}
        />
        <button disabled={busy || note === saved} onClick={saveNote}>
          Enregistrer
        </button>
      </div>
    </div>
  );
}

/** Right-hand panel: the rule, its occurrences, the evidence, and the triage. */
export function FindingDetail({
  rule,
  finding,
  path,
  caseId,
  filters,
  q,
  users,
  position,
  open,
  onPrev,
  onNext,
  onClose,
  onTriage,
  keeps,
  selection,
  version,
  busy,
  onMask,
  onList,
  onSay,
  ref,
}: {
  rule: RuleRef;
  /** Set when the list shows findings; otherwise the occurrences of the rule are loaded. */
  finding?: Finding;
  path: string;
  /** The case the findings belong to: where a value is pivoted on, and whose timeline opens. */
  caseId: number | null;
  filters: Record<string, string | string[] | undefined>;
  q: string;
  users: DirUser[];
  position: string;
  /** Small screens: the panel covers the list. */
  open: boolean;
  onPrev?: () => void;
  onNext?: () => void;
  onClose: () => void;
  /** Applies a change to one finding, or with null to the rule as listed; resolves to false when nothing was changed. */
  onTriage: (change: TriageChange, one: Finding | null) => Promise<boolean>;
  /** Whether a finding with this status stays in the list. */
  keeps: (s: TriageStatus) => boolean;
  /** Says what a selection made in the list holds: the triage then applies to it. */
  selection: string | null;
  /** Changes on every triage, to read the occurrences again. */
  version: number;
  busy: boolean;
  onMask: (host: string) => void;
  onList?: () => void;
  /** Says in the list's status line what an action on a value did. */
  onSay: (message: string) => void;
  ref?: Ref<DetailHandle>;
}) {
  const can = useCan();
  const nav = useNavigate();
  const assignId = useId();
  const key = JSON.stringify([rule.engine, rule.severity, rule.rule, filters]);
  const settled = useSettled(key, 90);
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
  }, [finding?.id, settled, key, view.offset, version]);
  const loaded = occ.data?.key === key ? occ.data : null;
  const current = finding ?? loaded?.items[Math.min(view.at, loaded.items.length - 1)] ?? null;
  const s = rule.summary;

  // A selection comes first, then the scope chosen below. A rule with one occurrence is that occurrence:
  // V right after J must not wait for it to be loaded.
  const one = selection || view.wide ? null : current;
  const ready = !!selection || view.wide || !!current || (!finding && s?.count === 1);
  const apply = async (change: TriageChange) => {
    if (!ready || busy) return false;
    const ok = await onTriage(change, one);
    // An occurrence that stays in the list gives way to the next one.
    if (ok && one && !finding && change.status && keeps(change.status)) setView((v) => ({ ...v, at: Math.min(v.at + 1, (loaded?.items.length ?? 1) - 1) }));
    return ok;
  };
  useImperativeHandle(ref, () => ({
    status: (st) => void apply({ status: st }),
    assign: () => document.getElementById(assignId)?.click(),
    mask: () => onMask(current?.host ?? ""),
    timeline: () => current && nav(timelineLink(caseId, current)),
    pivot: () => {
      const to = current && pivotLink(caseId, current);
      if (to) nav(to);
      else if (current) onSay(caseId ? "Cette détection n'a pas de cible sur laquelle pivoter." : "Le pivot se fait dans un dossier : cette collecte n'en a pas.");
    },
  }));

  return (
    <ValueActions value={{ caseId, say: onSay }}>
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
              <Evidence key={current.id} f={current} q={q} caseId={caseId} />
            </div>
          )}
        </div>
        {can("findings.triage") && (
          <footer className="triage">
            {selection ? (
              <p className="triage-scope">S'applique à la sélection : {selection}.</p>
            ) : (
              <div className="segmented" role="group" aria-label="Portée du tri">
                <button className={view.wide ? "on" : ""} aria-pressed={view.wide} onClick={() => setView({ ...view, wide: true })}>
                  Toute la règle
                </button>
                <button className={view.wide ? "" : "on"} aria-pressed={!view.wide} onClick={() => setView({ ...view, wide: false })}>
                  Cette détection
                </button>
              </div>
            )}
            {ready && (
              <Triage
                key={one ? `${one.id} ${one.triage_updated_at}` : `${key} ${version}`}
                finding={one}
                wide={!one}
                users={users}
                busy={busy}
                assignId={assignId}
                apply={apply}
              />
            )}
          </footer>
        )}
      </section>
    </ValueActions>
  );
}
