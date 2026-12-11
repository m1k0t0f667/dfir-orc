import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { Finding, RuleSummary, SEVERITIES, Severity, Suppression, TriageStatus } from "../types";
import {
  Drawer,
  Empty,
  ErrorNote,
  JsonView,
  Modal,
  Pager,
  SevBadge,
  TriageBadge,
  engineLabel,
  fmtDate,
  sevLabel,
  triageLabel,
  useAction,
  useLoad,
  usePager,
} from "./ui";

/** Findings of one collection or of a whole case, with triage (ADR 0010). */
export type FindingScope = { collectionId: number; caseId?: number | null } | { caseId: number; collectionId?: undefined };

type StatusFilter = "open" | "all" | TriageStatus;

const STATUS_FILTERS: { v: StatusFilter; label: string }[] = [
  { v: "open", label: "Ouvertes" },
  { v: "new", label: "À traiter" },
  { v: "in_progress", label: "En cours" },
  { v: "true_positive", label: "Vrais positifs" },
  { v: "false_positive", label: "Faux positifs" },
  { v: "benign", label: "Bénignes" },
  { v: "suppressed", label: "Supprimées (règle)" },
  { v: "all", label: "Toutes" },
];

const SETTABLE: TriageStatus[] = ["new", "in_progress", "true_positive", "false_positive", "benign"];

type DirUser = { id: number; username: string };

function base(scope: FindingScope) {
  return scope.collectionId ? `/collections/${scope.collectionId}` : `/cases/${scope.caseId}`;
}

function statusParam(s: StatusFilter): string[] | undefined {
  if (s === "open") return undefined;
  return [s];
}

export function useDirectory() {
  return useLoad(() => api.get<DirUser[]>("/users/directory"), []);
}

export default function FindingsPanel({ scope, hosts }: { scope: FindingScope; hosts?: { id: number; label: string }[] }) {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const [sev, setSev] = useState<Severity[]>(["critical", "high", "medium", "low"]);
  const [engine, setEngine] = useState("");
  const [status, setStatus] = useState<StatusFilter>("open");
  const [assignee, setAssignee] = useState("");
  const [host, setHost] = useState("");
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [rule, setRule] = useState(params.get("rule") ?? "");
  const [mode, setMode] = useState<"rules" | "list">(params.get("rule") ? "list" : "rules");
  const [open, setOpen] = useState<Finding | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [ruleAction, setRuleAction] = useState<{ r: RuleSummary; kind: "triage" | "suppress" } | null>(null);
  const [showSupp, setShowSupp] = useState(false);
  const dir = useDirectory();
  const act = useAction();
  const path = base(scope);
  const pager = usePager("findings", 100, [path, mode, sev.join(), engine, query, rule, status, assignee, host]);
  const { offset, limit } = pager;
  const caseId = scope.caseId ?? null;

  const filters = {
    severity: mode === "list" ? sev : undefined,
    engine,
    status: statusParam(status),
    assignee,
    collection_id: host || undefined,
    q: query,
  };
  useEffect(() => setSelected(new Set()), [sev, engine, query, rule, status, assignee, host]);
  const list = useLoad(
    () => api.get<{ total: number; items: Finding[] }>(`${path}/findings`, { ...filters, rule, limit, offset }),
    [path, mode, sev.join(), engine, query, rule, offset, limit, status, assignee, host],
  );
  const summary = useLoad(
    () => api.get<RuleSummary[]>(`${path}/findings/summary`, { ...filters, severity: undefined }),
    [path, engine, query, status, assignee, host],
  );
  const supps = useLoad(() => api.get<Suppression[]>("/suppressions", { case_id: caseId ?? undefined }), [caseId]);

  const reloadAll = () => {
    list.reload();
    summary.reload();
    supps.reload();
  };
  const showRule = (r: string) => {
    setRule(r);
    setMode("list");
    params.set("rule", r);
    setParams(params, { replace: true });
  };
  const triage = (body: Record<string, unknown>) =>
    act.run(() => api.post<{ updated: number }>("/findings/triage", body)).then((r) => {
      if (r) {
        setSelected(new Set());
        reloadAll();
      }
      return r;
    });
  const items = list.data?.items ?? [];
  const allChecked = items.length > 0 && items.every((f) => selected.has(f.id));
  const showHost = !scope.collectionId;

  return (
    <section className="panel">
      <div className="toolbar">
        <div className="segmented">
          <button className={mode === "rules" ? "on" : ""} onClick={() => setMode("rules")}>
            Par règle
          </button>
          <button className={mode === "list" ? "on" : ""} onClick={() => setMode("list")}>
            Détections
          </button>
        </div>
        <select value={status} onChange={(e) => setStatus(e.target.value as StatusFilter)} aria-label="Statut de tri">
          {STATUS_FILTERS.map((s) => (
            <option key={s.v} value={s.v}>
              {s.label}
            </option>
          ))}
        </select>
        <select value={assignee} onChange={(e) => setAssignee(e.target.value)} aria-label="Analyste">
          <option value="">Tous les analystes</option>
          <option value="me">Attribuées à moi</option>
          <option value="none">Non attribuées</option>
          {dir.data?.map((u) => (
            <option key={u.id} value={u.id}>
              {u.username}
            </option>
          ))}
        </select>
        <select value={engine} onChange={(e) => setEngine(e.target.value)} aria-label="Moteur">
          <option value="">Tous les moteurs</option>
          {Object.entries(engineLabel)
            .filter(([k]) => k !== "timeline")
            .map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
        </select>
        {hosts && hosts.length > 1 && (
          <select value={host} onChange={(e) => setHost(e.target.value)} aria-label="Machine">
            <option value="">Toutes les machines</option>
            {hosts.map((h) => (
              <option key={h.id} value={h.id}>
                {h.label}
              </option>
            ))}
          </select>
        )}
        <form
          className="row grow"
          onSubmit={(e) => {
            e.preventDefault();
            setQuery(q);
          }}
        >
          <input className="grow" placeholder="Rechercher (règle, cible, contenu)" value={q} onChange={(e) => setQ(e.target.value)} />
          <button>Rechercher</button>
        </form>
      </div>
      {mode === "list" && (
        <div className="toolbar">
          <div className="row" style={{ gap: 6 }}>
            {SEVERITIES.map((s) => (
              <label key={s} className="check small">
                <input type="checkbox" checked={sev.includes(s)} onChange={() => setSev((x) => (x.includes(s) ? x.filter((y) => y !== s) : [...x, s]))} />
                {sevLabel[s]}
              </label>
            ))}
          </div>
          {rule && (
            <span className="badge">
              Règle : {rule}
              <button
                className="ghost small"
                style={{ padding: 0 }}
                onClick={() => {
                  setRule("");
                  params.delete("rule");
                  setParams(params, { replace: true });
                }}
                aria-label="Retirer le filtre de règle"
              >
                ×
              </button>
            </span>
          )}
          {can("analyst") && selected.size > 0 && (
            <div className="row spacer" style={{ gap: 6 }}>
              <span className="small">{selected.size} sélectionnée(s) :</span>
              {SETTABLE.map((s) => (
                <button key={s} className="small" disabled={act.busy} onClick={() => triage({ finding_ids: [...selected], status: s })}>
                  {triageLabel[s]}
                </button>
              ))}
            </div>
          )}
        </div>
      )}
      <ErrorNote error={act.error} />

      {mode === "rules" ? (
        summary.data && summary.data.length === 0 ? (
          <Empty title="Aucune détection">
            {status === "open" ? "Rien à traiter avec ces filtres. Choisissez « Toutes » pour voir aussi les détections closes." : "Aucune détection pour ces filtres."}
          </Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Sévérité</th>
                  <th>Règle</th>
                  <th>Moteur</th>
                  <th className="num">Occurrences</th>
                  {showHost && <th className="num">Machines</th>}
                  <th>Première</th>
                  <th>Dernière</th>
                  {can("analyst") && <th />}
                </tr>
              </thead>
              <tbody>
                {summary.data?.map((h, i) => (
                  <tr key={i} className="clickable" onClick={() => showRule(h.rule)}>
                    <td>
                      <SevBadge s={h.severity} />
                    </td>
                    <td style={{ overflowWrap: "anywhere" }}>{h.rule}</td>
                    <td>{engineLabel[h.engine] ?? h.engine}</td>
                    <td className="num">
                      {h.count.toLocaleString("fr-FR")}
                      {h.open !== h.count && <div className="muted small">{h.open.toLocaleString("fr-FR")} ouvertes</div>}
                    </td>
                    {showHost && <td className="num">{h.hosts}</td>}
                    <td className="nowrap small">{fmtDate(h.first)}</td>
                    <td className="nowrap small">{fmtDate(h.last)}</td>
                    {can("analyst") && (
                      <td className="nowrap" onClick={(e) => e.stopPropagation()}>
                        <button className="small" onClick={() => setRuleAction({ r: h, kind: "triage" })}>
                          Qualifier
                        </button>
                        <button className="small ghost" onClick={() => setRuleAction({ r: h, kind: "suppress" })}>
                          Supprimer la règle
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : (
        <>
          <ErrorNote error={list.error} />
          {list.data && items.length > 0 && (
            <Pager compact total={list.data.total} offset={offset} limit={limit} onChange={pager.go} loading={list.loading} />
          )}
          {list.data && items.length === 0 ? (
            <Empty title="Aucune détection pour ces filtres" />
          ) : (
            <div ref={pager.anchor} className={`table-wrap${list.loading ? " is-loading" : ""}`}>
              <table>
                <thead>
                  <tr>
                    {can("analyst") && (
                      <th style={{ width: 28 }}>
                        <input
                          type="checkbox"
                          aria-label="Tout sélectionner"
                          checked={allChecked}
                          onChange={() => setSelected(allChecked ? new Set() : new Set(items.map((f) => f.id)))}
                        />
                      </th>
                    )}
                    <th>Horodatage</th>
                    <th>Sévérité</th>
                    <th>Règle</th>
                    <th>Cible</th>
                    {showHost && <th>Machine</th>}
                    <th>Tri</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((f) => (
                    <tr key={f.id} className={`clickable${open?.id === f.id ? " selected" : ""}`} onClick={() => setOpen(f)}>
                      {can("analyst") && (
                        <td onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            aria-label="Sélectionner"
                            checked={selected.has(f.id)}
                            onChange={() =>
                              setSelected((s) => {
                                const n = new Set(s);
                                n.has(f.id) ? n.delete(f.id) : n.add(f.id);
                                return n;
                              })
                            }
                          />
                        </td>
                      )}
                      <td className="nowrap small">{fmtDate(f.ts)}</td>
                      <td>
                        <SevBadge s={f.severity} />
                      </td>
                      <td>
                        {f.rule_title}
                        <div className="muted small">{engineLabel[f.engine] ?? f.engine}</div>
                      </td>
                      <td className="mono small" style={{ maxWidth: 360, overflowWrap: "anywhere" }}>
                        {f.target}
                      </td>
                      {showHost && <td>{f.collection_host || f.collection_name}</td>}
                      <td>
                        <TriageBadge s={f.triage_status} />
                        {f.assignee && <div className="muted small">{f.assignee}</div>}
                        {f.triage_note && (
                          <div className="muted small" title={f.triage_note}>
                            💬
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {list.data && (
            <Pager total={list.data.total} offset={offset} limit={limit} onChange={pager.go} onLimit={pager.setLimit} loading={list.loading} />
          )}
        </>
      )}

      <div className="panel-body">
        <button className="small ghost" onClick={() => setShowSupp((x) => !x)}>
          {showSupp ? "Masquer" : "Voir"} les règles supprimées ({supps.data?.length ?? 0})
        </button>
        {showSupp && <SuppressionList items={supps.data ?? []} onChange={reloadAll} />}
      </div>

      {open && (
        <FindingDrawer
          f={open}
          users={dir.data ?? []}
          onClose={() => setOpen(null)}
          onSaved={(patch) => {
            setOpen({ ...open, ...patch });
            reloadAll();
          }}
          onSuppress={() =>
            setRuleAction({
              r: { rule: open.rule_title, engine: open.engine, severity: open.severity, count: 0, open: 0, hosts: 0, first: null, last: null },
              kind: "suppress",
            })
          }
        />
      )}
      {ruleAction?.kind === "triage" && (
        <RuleTriageDialog
          r={ruleAction.r}
          scope={scope}
          users={dir.data ?? []}
          onClose={() => setRuleAction(null)}
          onDone={() => {
            setRuleAction(null);
            reloadAll();
          }}
        />
      )}
      {ruleAction?.kind === "suppress" && (
        <SuppressDialog
          r={ruleAction.r}
          caseId={caseId}
          host={open?.rule_title === ruleAction.r.rule ? open.host : ""}
          onClose={() => setRuleAction(null)}
          onDone={() => {
            setRuleAction(null);
            setOpen(null);
            reloadAll();
          }}
        />
      )}
    </section>
  );
}

function FindingDrawer({
  f,
  users,
  onClose,
  onSaved,
  onSuppress,
}: {
  f: Finding;
  users: DirUser[];
  onClose: () => void;
  onSaved: (patch: Partial<Finding>) => void;
  onSuppress: () => void;
}) {
  const { can, user } = useAuth();
  const [status, setStatus] = useState<string>(f.triage_status === "suppressed" ? "" : f.triage_status);
  const [assignee, setAssignee] = useState<number>(f.assignee_id ?? 0);
  const [note, setNote] = useState(f.triage_note);
  const act = useAction();
  useEffect(() => {
    setStatus(f.triage_status === "suppressed" ? "" : f.triage_status);
    setAssignee(f.assignee_id ?? 0);
    setNote(f.triage_note);
  }, [f.id]);
  const save = () =>
    act
      .run(() =>
        api.post("/findings/triage", {
          finding_ids: [f.id],
          status: status || undefined,
          note,
          assignee_id: assignee,
        }),
      )
      .then((r) => {
        if (r !== undefined) {
          const u = users.find((x) => x.id === assignee);
          onSaved({
            triage_status: (status || f.triage_status) as TriageStatus,
            triage_note: note,
            assignee_id: assignee || null,
            assignee: u?.username ?? "",
            triage_updated_by: user?.username ?? "",
            triage_updated_at: new Date().toISOString(),
          });
        }
      });
  return (
    <Drawer
      title={
        <div className="stack-s">
          <div className="row" style={{ gap: 6 }}>
            <SevBadge s={f.severity} />
            <TriageBadge s={f.triage_status} />
          </div>
          <h2 style={{ overflowWrap: "anywhere" }}>{f.rule_title}</h2>
        </div>
      }
      onClose={onClose}
    >
      <div className="stack">
        <dl className="facts">
          <dt>Moteur</dt>
          <dd>{engineLabel[f.engine] ?? f.engine}</dd>
          <dt>Horodatage</dt>
          <dd>{fmtDate(f.ts)}</dd>
          <dt>Machine</dt>
          <dd>{f.host || f.collection_host || "—"}</dd>
          <dt>Collecte</dt>
          <dd>{f.collection_name}</dd>
          <dt>Cible</dt>
          <dd className="mono small" style={{ overflowWrap: "anywhere" }}>
            {f.target}
          </dd>
          <dt>Identifiant</dt>
          <dd className="mono small">{f.rule_id || "—"}</dd>
          {f.triage_updated_at && (
            <>
              <dt>Dernier tri</dt>
              <dd>
                {fmtDate(f.triage_updated_at)} par {f.triage_updated_by || "—"}
              </dd>
            </>
          )}
        </dl>
        {can("analyst") ? (
          <div className="stack-s">
            <h3>Tri</h3>
            {f.triage_status === "suppressed" && (
              <div className="notice warn small">
                Masquée par une règle de suppression. Choisir un statut ici la qualifie individuellement.
              </div>
            )}
            <div className="row">
              <label className="field grow">
                Statut
                <select value={status} onChange={(e) => setStatus(e.target.value)}>
                  {f.triage_status === "suppressed" && <option value="">Supprimée (règle)</option>}
                  {SETTABLE.map((s) => (
                    <option key={s} value={s}>
                      {triageLabel[s]}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field grow">
                Attribuée à
                <select value={assignee} onChange={(e) => setAssignee(Number(e.target.value))}>
                  <option value={0}>Personne</option>
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.username}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <label className="field">
              Commentaire
              <textarea style={{ minHeight: 90, fontFamily: "var(--font)" }} value={note} onChange={(e) => setNote(e.target.value)} />
            </label>
            <ErrorNote error={act.error} />
            <div className="row">
              <button className="primary" disabled={act.busy} onClick={save}>
                Enregistrer le tri
              </button>
              <button className="ghost spacer" onClick={onSuppress}>
                Supprimer cette règle…
              </button>
            </div>
            <p className="muted small">Le tri est conservé quand l'analyse est relancée ou que les règles sont mises à jour.</p>
          </div>
        ) : (
          f.triage_note && (
            <div className="notice">
              <b>Commentaire :</b> {f.triage_note}
            </div>
          )
        )}
        <JsonView value={f.data} />
      </div>
    </Drawer>
  );
}

function RuleTriageDialog({
  r,
  scope,
  users,
  onClose,
  onDone,
}: {
  r: RuleSummary;
  scope: FindingScope;
  users: DirUser[];
  onClose: () => void;
  onDone: () => void;
}) {
  const [status, setStatus] = useState<TriageStatus>("false_positive");
  const [assignee, setAssignee] = useState(-1);
  const [note, setNote] = useState("");
  const act = useAction();
  const where = scope.collectionId ? "cette collecte" : "toutes les machines du dossier";
  return (
    <Modal
      title="Qualifier toute la règle"
      onClose={onClose}
      footer={
        <button
          className="primary"
          disabled={act.busy}
          onClick={() =>
            act
              .run(() =>
                api.post("/findings/triage", {
                  rule: {
                    engine: r.engine,
                    rule_title: r.rule,
                    collection_id: scope.collectionId ?? 0,
                    case_id: scope.collectionId ? 0 : scope.caseId,
                  },
                  status,
                  note: note || undefined,
                  assignee_id: assignee >= 0 ? assignee : undefined,
                }),
              )
              .then((x) => x !== undefined && onDone())
          }
        >
          Appliquer
        </button>
      }
    >
      <div className="stack">
        <p>
          Toutes les détections actuelles de « <b>{r.rule}</b> » ({engineLabel[r.engine] ?? r.engine}) sur {where}.
          Les détections futures de cette règle ne sont pas concernées : pour elles, utilisez « Supprimer la règle ».
        </p>
        <label className="field">
          Statut
          <select value={status} onChange={(e) => setStatus(e.target.value as TriageStatus)}>
            {SETTABLE.map((s) => (
              <option key={s} value={s}>
                {triageLabel[s]}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          Attribuer à
          <select value={assignee} onChange={(e) => setAssignee(Number(e.target.value))}>
            <option value={-1}>Ne pas changer</option>
            <option value={0}>Personne</option>
            {users.map((u) => (
              <option key={u.id} value={u.id}>
                {u.username}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          Commentaire (remplace les commentaires existants s'il est rempli)
          <textarea style={{ minHeight: 70, fontFamily: "var(--font)" }} value={note} onChange={(e) => setNote(e.target.value)} />
        </label>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

function SuppressDialog({
  r,
  caseId,
  host: initialHost,
  onClose,
  onDone,
}: {
  r: RuleSummary;
  caseId: number | null;
  host: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const { can } = useAuth();
  const [global, setGlobal] = useState(!caseId);
  const [host, setHost] = useState("");
  const [contains, setContains] = useState("");
  const [reason, setReason] = useState("");
  const act = useAction();
  return (
    <Modal
      title="Supprimer une règle bruyante"
      onClose={onClose}
      footer={
        <button
          className="primary"
          disabled={act.busy || !reason.trim() || (global && !can("admin"))}
          onClick={() =>
            act
              .run(() =>
                api.post("/suppressions", {
                  case_id: global ? null : caseId,
                  engine: r.engine,
                  rule_title: r.rule,
                  host,
                  target_contains: contains,
                  reason,
                }),
              )
              .then((x) => x !== undefined && onDone())
          }
        >
          Supprimer la règle
        </button>
      }
    >
      <div className="stack">
        <p>
          Les détections de « <b>{r.rule}</b> » ({engineLabel[r.engine] ?? r.engine}) seront masquées, <b>y compris celles des analyses futures</b>.
          Elles restent consultables avec le filtre « Supprimées ». Une détection déjà qualifiée garde son statut.
        </p>
        {caseId ? (
          <label className="check">
            <input type="checkbox" checked={global} disabled={!can("admin")} onChange={(e) => setGlobal(e.target.checked)} />
            Sur toute la plateforme (tous les dossiers){!can("admin") && " — réservé aux administrateurs"}
          </label>
        ) : (
          <div className="notice warn small">
            Cette collecte n'est rattachée à aucun dossier : la suppression s'appliquera à toute la plateforme
            {!can("admin") && " et demande un compte administrateur"}.
          </div>
        )}
        <label className="field">
          Seulement sur la machine (facultatif)
          <input value={host} onChange={(e) => setHost(e.target.value)} placeholder={initialHost || "nom tel qu'affiché dans la détection"} />
        </label>
        <label className="field">
          Seulement si la cible contient (facultatif)
          <input value={contains} onChange={(e) => setContains(e.target.value)} placeholder="ex. C:\\Program Files\\Agent\\" />
        </label>
        <label className="field">
          Raison (obligatoire, visible de tous)
          <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="ex. agent de sauvegarde légitime" />
        </label>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

function SuppressionList({ items, onChange }: { items: Suppression[]; onChange: () => void }) {
  const { can } = useAuth();
  const act = useAction();
  if (items.length === 0) return <p className="muted small">Aucune règle supprimée.</p>;
  return (
    <div className="table-wrap">
      <ErrorNote error={act.error} />
      <table>
        <thead>
          <tr>
            <th>Règle</th>
            <th>Portée</th>
            <th>Conditions</th>
            <th>Raison</th>
            <th className="num">Masquées</th>
            <th>Créée</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {items.map((s) => (
            <tr key={s.id}>
              <td>
                {s.rule_title}
                <div className="muted small">{engineLabel[s.engine] ?? s.engine}</div>
              </td>
              <td>{s.case_id ? s.case_name : <span className="badge warn">Plateforme</span>}</td>
              <td className="small">
                {s.host && <div>machine = {s.host}</div>}
                {s.target_contains && <div>cible contient « {s.target_contains} »</div>}
                {!s.host && !s.target_contains && "—"}
              </td>
              <td>{s.reason}</td>
              <td className="num">{s.matches.toLocaleString("fr-FR")}</td>
              <td className="nowrap small">
                {fmtDate(s.created_at)}
                <div className="muted">{s.created_by}</div>
              </td>
              <td>
                {can(s.case_id ? "analyst" : "admin") && (
                  <button
                    className="small danger"
                    disabled={act.busy}
                    onClick={() =>
                      window.confirm("Réactiver cette règle ? Ses détections réapparaîtront comme « à traiter ».") &&
                      act.run(() => api.del(`/suppressions/${s.id}`)).then(onChange)
                    }
                  >
                    Réactiver
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
