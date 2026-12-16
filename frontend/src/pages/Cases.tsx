import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { AuditTable } from "../components/AuditTable";
import { DeleteCaseDialog, DeletionsPanel } from "../components/Deletions";
import FindingsPanel from "../components/Findings";
import { Icon } from "../components/icons";
import { Menu, MenuItem } from "../components/Menu";
import { CaseView, Pane, PaneHead, caseViews } from "../components/Shell";
import { Drawer, Empty, ErrorNote, JsonView, Modal, Pager, SevCount, fmtDate, iocTypeLabel, useAction, useLoad, usePager } from "../components/ui";
import { Case, CaseEvent, Collection, IOC_TYPES, PivotHost } from "../types";
import { CollectionsTable } from "./Collections";
import { CollectorsTable } from "./Collectors";
import { CaseStack } from "./CaseStack";
import { IocPanel } from "./Iocs";
import { MembersDialog } from "../components/Members";
import { useWorkspace, useCan } from "../workspace";

function CaseDialog({ initial, onClose, onSaved }: { initial?: Case; onClose: () => void; onSaved: (c: Case) => void }) {
  const [name, setName] = useState(initial?.name ?? "");
  const [desc, setDesc] = useState(initial?.description ?? "");
  const act = useAction();
  const save = () =>
    act
      .run(() =>
        initial
          ? api.patch<Case>(`/cases/${initial.id}`, { name, description: desc })
          : api.post<Case>("/cases", { name, description: desc }),
      )
      .then((c) => c && onSaved(c));
  return (
    <Modal
      title={initial ? "Modifier le dossier" : "Nouveau dossier"}
      onClose={onClose}
      footer={
        <button className="primary" disabled={!name.trim() || act.busy} onClick={save}>
          {initial ? "Enregistrer" : "Créer le dossier"}
        </button>
      }
    >
      <div className="stack">
        <label className="field">
          Nom
          <input value={name} onChange={(e) => setName(e.target.value)} autoFocus placeholder="INC-2026-042 — poste comptabilité" />
        </label>
        <label className="field">
          Description
          <textarea style={{ minHeight: 100, fontFamily: "var(--font)" }} value={desc} onChange={(e) => setDesc(e.target.value)} />
        </label>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

const converting = (c: Case) => c.state !== "ready" && !c.state_error;

/** A case from an older version whose evidence is not in its own database yet. */
function CaseState({ c }: { c: Case }) {
  if (c.state_error)
    return (
      <div className="notice err">
        <b>La conversion du dossier a échoué.</b> {c.state_error}. Ses données d'origine sont conservées ; un nouvel essai a lieu à chaque
        démarrage du serveur.
      </div>
    );
  return (
    <div className="notice">
      <b>Conversion en cours.</b> Les données de ce dossier sont copiées dans sa propre base. Il s'ouvrira dès la fin de la copie.
    </div>
  );
}

export default function Cases() {
  const can = useCan();
  const nav = useNavigate();
  const workspace = useWorkspace();
  const [creating, setCreating] = useState(false);
  const join = useAction();
  const { data, error } = useLoad(() => api.get<Case[]>("/cases"), [], { pollMs: 3000, pollWhile: (d) => d.some(converting) });
  return (
    <Pane
      flush
      head={
        <PaneHead title="Dossiers">
          {can("cases.create") && (
            <button className="primary spacer" onClick={() => setCreating(true)}>
              Nouveau dossier
            </button>
          )}
        </PaneHead>
      }
    >
      <ErrorNote error={error || join.error} />
      <section className="panel">
        {data && data.length === 0 ? (
          <Empty title="Aucun dossier">Créez un dossier pour regrouper les éléments d'un incident.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Dossier</th>
                  <th>Statut</th>
                  <th className="num">Collectes</th>
                  <th className="num">Collecteurs</th>
                  <th className="num">Critiques</th>
                  <th className="num">Élevées</th>
                  <th>Créé</th>
                </tr>
              </thead>
              <tbody>
                {data?.map((c) => (
                  <tr key={c.id} className={c.member ? "clickable" : ""} onClick={() => c.member && nav(`/cases/${c.id}`)}>
                    <td>
                      {c.member ? (
                        <Link to={`/cases/${c.id}`}>{c.name}</Link>
                      ) : (
                        <>
                          <span className="muted">{c.name}</span>{" "}
                          <button
                            className="small"
                            disabled={join.busy}
                            title="Vous n'êtes pas membre de ce dossier"
                            onClick={() =>
                              window.confirm(
                                `Rejoindre « ${c.name} » comme responsable ? Les membres le verront dans le journal du dossier.`,
                              ) &&
                              join.run(() => api.post(`/cases/${c.id}/join`, {})).then((r) => {
                                if (r === undefined) return;
                                workspace.reload();
                                nav(`/cases/${c.id}`);
                              })
                            }
                          >
                            Rejoindre
                          </button>
                        </>
                      )}
                      {c.description && <div className="muted small">{c.description.slice(0, 120)}</div>}
                    </td>
                    <td>
                      <span className={`badge ${c.status === "open" ? "warn" : ""}`}>{c.status === "open" ? "Ouvert" : "Clos"}</span>{" "}
                      {c.state !== "ready" &&
                        (c.state_error ? <span className="badge err">Conversion échouée</span> : <span className="badge busy">Conversion</span>)}
                    </td>
                    <td className="num">{c.state === "ready" && c.member ? c.collections : "—"}</td>
                    <td className="num">{c.state === "ready" && c.member ? c.collectors : "—"}</td>
                    <td className="num">{c.critical ? <SevCount s="critical" n={c.critical} /> : "—"}</td>
                    <td className="num">{c.high ? <SevCount s="high" n={c.high} /> : "—"}</td>
                    <td className="nowrap">
                      {fmtDate(c.created_at)}
                      <div className="muted small">{c.created_by}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {can("deletions.manage") && <DeletionsPanel />}
      {creating && <CaseDialog onClose={() => setCreating(false)} onSaved={(c) => nav(`/cases/${c.id}`)} />}
    </Pane>
  );
}

const TLPS = [
  ["clear", "TLP:CLEAR — diffusion libre"],
  ["green", "TLP:GREEN — communauté"],
  ["amber", "TLP:AMBER — organisation et ses clients"],
  ["amber+strict", "TLP:AMBER+STRICT — organisation seulement"],
  ["red", "TLP:RED — destinataires nommés"],
] as const;

// Export of the case's indicators for MISP or a STIX 2.1 consumer (ADR 0016).
function ExportDialog({ caseId, onClose }: { caseId: string; onClose: () => void }) {
  const [format, setFormat] = useState<"misp" | "stix">("misp");
  const [tlp, setTlp] = useState("amber");
  const [seen, setSeen] = useState(false);
  const [users, setUsers] = useState(false);
  const q = new URLSearchParams({ format, tlp });
  if (seen) q.set("scope", "seen");
  if (users) q.set("users", "1");
  return (
    <Modal
      title="Exporter les IOC"
      onClose={onClose}
      footer={
        <a className="btn primary" href={`/api/cases/${caseId}/export?${q}`} onClick={onClose}>
          Télécharger
        </a>
      }
    >
      <div className="stack">
        <p className="muted small">
          Seuls les indicateurs sortent : IOC du dossier et IOC globaux retrouvés dans ses collectes. Ni machines, ni événements, ni détections.
          Les IOC désactivés ne sont pas exportés.
        </p>
        <div className="segmented">
          <button className={format === "misp" ? "on" : ""} onClick={() => setFormat("misp")}>
            Événement MISP
          </button>
          <button className={format === "stix" ? "on" : ""} onClick={() => setFormat("stix")}>
            Bundle STIX 2.1
          </button>
        </div>
        <label className="field">
          Marquage
          <select value={tlp} onChange={(e) => setTlp(e.target.value)}>
            {TLPS.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <label className="check">
          <input type="checkbox" checked={seen} onChange={(e) => setSeen(e.target.checked)} /> Seulement les IOC retrouvés dans le dossier
        </label>
        <label className="check">
          <input type="checkbox" checked={users} onChange={(e) => setUsers(e.target.checked)} /> Inclure les comptes utilisateurs (souvent des
          noms de salariés)
        </label>
        {format === "stix" && <p className="muted small">Les chaînes libres et les noms de machine n'ont pas d'équivalent STIX et sont omis.</p>}
        {format === "misp" && <p className="muted small">Distribution « votre organisation seulement » ; à importer via « Add event from JSON ».</p>}
      </div>
    </Modal>
  );
}

export function CaseDetail() {
  const { id } = useParams();
  const can = useCan();
  const nav = useNavigate();
  const workspace = useWorkspace();
  const [editing, setEditing] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [auditing, setAuditing] = useState(false);
  const [members, setMembers] = useState(false);
  const [params, setParams] = useSearchParams();
  const asked = params.get("tab") ?? "";
  const tab: CaseView = asked in caseViews ? (asked as CaseView) : "overview";
  const pivot = (q: string, type: string) => setParams({ tab: "pivot", q, type });
  const { data, error, reload } = useLoad(() => api.get<Case>(`/cases/${id}`), [id], { pollMs: 3000, pollWhile: converting });
  const ready = data?.id === Number(id) && data.state === "ready";
  const colls = useLoad(() => (ready ? api.get<Collection[]>("/collections", { case_id: id }) : Promise.resolve([])), [id, ready]);
  const hosts = (colls.data ?? []).map((c) => ({ id: c.id, label: c.hostname || c.name }));
  const act = useAction();
  if (!data || data.id !== Number(id))
    return (
      <Pane head={<PaneHead title="Dossier" back={{ to: "/cases", label: "Tous les dossiers" }} />}>
        <ErrorNote error={error} />
      </Pane>
    );
  if (!ready)
    return (
      <Pane head={<PaneHead title={data.name} back={{ to: "/cases", label: "Tous les dossiers" }} />}>
        <CaseState c={data} />
      </Pane>
    );
  const closed = data.status === "closed";
  const refresh = () => {
    reload();
    workspace.reload();
  };
  const actions: MenuItem[] = [
    ...(can("case.update") ? ([{ label: "Modifier le dossier…", onSelect: () => setEditing(true) }] satisfies MenuItem[]) : []),
    ...(can("collections.write") ? ([{ label: "Importer une collecte…", to: `/collections?case_id=${id}` }] satisfies MenuItem[]) : []),
    ...(can("collectors.write") ? ([{ label: "Créer un collecteur…", to: `/collectors/new?case_id=${id}` }] satisfies MenuItem[]) : []),
    ...(can("case.update") || can("collections.write") || can("collectors.write") ? (["separator"] satisfies MenuItem[]) : []),
    { label: "Exporter les IOC…", onSelect: () => setExporting(true) },
    { label: "Rapport d'incident", href: `/api/cases/${id}/report`, newTab: true },
    { label: "Rapport en Markdown", href: `/api/cases/${id}/report?format=md` },
    { label: "Membres…", onSelect: () => setMembers(true) },
    ...(can("case.update")
      ? ([
          "separator",
          {
            label: closed ? "Rouvrir le dossier" : "Clore le dossier",
            onSelect: () => act.run(() => api.patch(`/cases/${id}`, { status: closed ? "open" : "closed" })).then(refresh),
          },
        ] satisfies MenuItem[])
      : []),
    ...(can("case.audit") ? ([{ label: "Journal du dossier…", onSelect: () => setAuditing(true) }] satisfies MenuItem[]) : []),
    ...(can("case.delete")
      ? ([
          {
            label: "Supprimer le dossier…",
            danger: true,
            onSelect: () => setDeleting(true),
          },
        ] satisfies MenuItem[])
      : []),
  ];
  const head = (
    <PaneHead title={caseViews[tab].label}>
      {closed && <span className="badge">Dossier clos</span>}
      <span className="spacer" />
      {tab === "overview" && can("collections.write") && (
        <Link className="btn" to={`/collections?case_id=${id}`}>
          Importer une collecte
        </Link>
      )}
      {tab === "overview" && can("collectors.write") && (
        <Link className="btn primary" to={`/collectors/new?case_id=${id}`}>
          Créer un collecteur
        </Link>
      )}
      {tab === "iocs" && <button onClick={() => setExporting(true)}>Exporter les IOC</button>}
      <Menu label="Actions du dossier" items={actions}>
        <Icon n="more" />
      </Menu>
    </PaneHead>
  );
  return (
    <>
      {tab === "findings" ? (
        <FindingsPanel
          key={id}
          scope={{ caseId: Number(id) }}
          hosts={hosts}
          head={
            <>
              {head}
              <ErrorNote error={act.error} />
            </>
          }
        />
      ) : tab === "overview" ? (
        <Pane head={head}>
          <div className="stack">
            <ErrorNote error={act.error} />
            {data.description && <p className="case-desc">{data.description}</p>}
            <section className="panel">
              <div className="panel-head">
                <h2>Collectes</h2>
              </div>
              <CollectionsTable caseId={Number(id)} />
            </section>
            <section className="panel">
              <div className="panel-head">
                <h2>Collecteurs</h2>
              </div>
              <CollectorsTable caseId={Number(id)} />
            </section>
          </div>
        </Pane>
      ) : (
        <Pane head={head} flush>
          <ErrorNote error={act.error} />
          {tab === "timeline" && <CaseTimeline caseId={Number(id)} hosts={hosts} initialQuery={params.get("q") ?? ""} />}
          {tab === "pivot" && (
            <CasePivot
              caseId={Number(id)}
              initial={params.get("q") ?? ""}
              initialType={params.get("type") ?? "auto"}
              onTimeline={(q) => setParams({ tab: "timeline", q })}
            />
          )}
          {tab === "rare" && <CaseStack caseId={Number(id)} onPivot={(q) => pivot(q, "")} />}
          {tab === "iocs" && <IocPanel caseId={Number(id)} onPivot={pivot} />}
        </Pane>
      )}
      {deleting && <DeleteCaseDialog c={data} onClose={() => setDeleting(false)} onDone={() => nav("/cases")} />}
      {members && (
        <MembersDialog
          caseId={data.id}
          onClose={() => setMembers(false)}
          onLeft={() => {
            workspace.reload();
            nav("/cases");
          }}
        />
      )}
      {auditing && (
        <Modal title="Journal du dossier" wide onClose={() => setAuditing(false)}>
          <AuditTable path={`/cases/${id}/audit`} />
        </Modal>
      )}
      {exporting && <ExportDialog caseId={id!} onClose={() => setExporting(false)} />}
      {editing && (
        <CaseDialog
          initial={data}
          onClose={() => setEditing(false)}
          onSaved={() => {
            setEditing(false);
            refresh();
          }}
        />
      )}
    </>
  );
}

/** Merged timeline of every machine of the case (ADR 0009). */
function CaseTimeline({ caseId, hosts, initialQuery }: { caseId: number; hosts: { id: number; label: string }[]; initialQuery: string }) {
  const [q, setQ] = useState(initialQuery);
  const [query, setQuery] = useState(initialQuery);
  const [host, setHost] = useState("");
  const [artifact, setArtifact] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [dated, setDated] = useState(true);
  const [order, setOrder] = useState<"asc" | "desc">("asc");
  const [open, setOpen] = useState<CaseEvent | null>(null);
  const pager = usePager("case-timeline", 200, [caseId, query, host, artifact, from, to, dated, order]);
  const { offset, limit } = pager;
  const arts = useLoad(() => api.get<{ artifact: string; count: number; hosts: number }[]>(`/cases/${caseId}/artifacts`), [caseId]);
  const list = useLoad(
    () =>
      api.get<{ total: number; total_capped: boolean; max_depth: number; items: CaseEvent[] }>(`/cases/${caseId}/timeline`, {
        q: query,
        collection_id: host || undefined,
        artifact: artifact ? [artifact] : undefined,
        from,
        to,
        dated: dated ? "1" : "",
        order,
        limit,
        offset,
      }),
    [caseId, query, host, artifact, from, to, dated, order, offset, limit],
  );
  const hostIndex = new Map(hosts.map((h, i) => [h.id, i]));
  const maxDepth = list.data?.max_depth ?? 10000;
  return (
    <section className="panel">
      <div className="toolbar">
        <select value={host} onChange={(e) => setHost(e.target.value)} aria-label="Machine">
          <option value="">Toutes les machines ({hosts.length})</option>
          {hosts.map((h) => (
            <option key={h.id} value={h.id}>
              {h.label}
            </option>
          ))}
        </select>
        <select value={artifact} onChange={(e) => setArtifact(e.target.value)} style={{ maxWidth: 300 }} aria-label="Artefact">
          <option value="">Tous les artefacts ({arts.data?.length ?? "…"})</option>
          {arts.data?.map((a) => (
            <option key={a.artifact} value={a.artifact}>
              {a.artifact} ({a.count.toLocaleString("fr-FR")}, {a.hosts} machine{a.hosts > 1 ? "s" : ""})
            </option>
          ))}
        </select>
        <label className="field small" style={{ flexDirection: "row", alignItems: "center", fontWeight: 400 }}>
          Du
          <input type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} />
        </label>
        <label className="field small" style={{ flexDirection: "row", alignItems: "center", fontWeight: 400 }}>
          au
          <input type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} />
        </label>
        <label className="check small">
          <input type="checkbox" checked={dated} onChange={(e) => setDated(e.target.checked)} />
          Datés uniquement
        </label>
        <button className="small" onClick={() => setOrder(order === "asc" ? "desc" : "asc")}>
          {order === "asc" ? "Plus anciens d'abord" : "Plus récents d'abord"}
        </button>
        <form
          className="row grow"
          onSubmit={(e) => {
            e.preventDefault();
            setQuery(q);
          }}
        >
          <input className="grow" placeholder="Rechercher sur toutes les machines (IP, URL, compte…)" value={q} onChange={(e) => setQ(e.target.value)} />
          <button>Rechercher</button>
        </form>
      </div>
      <ErrorNote error={list.error} />
      {list.data && list.data.items.length > 0 && (
        <Pager
          compact
          total={Math.min(list.data.total, maxDepth)}
          capped={list.data.total_capped || list.data.total > maxDepth}
          offset={offset}
          limit={limit}
          onChange={pager.go}
          loading={list.loading}
        />
      )}
      {list.data && list.data.items.length === 0 ? (
        <Empty title="Aucun événement pour ces filtres">
          {hosts.length === 0 ? "Aucune collecte n'est rattachée à ce dossier." : "Élargissez la période ou retirez des filtres."}
        </Empty>
      ) : (
        <div ref={pager.anchor} className={`table-wrap${list.loading ? " is-loading" : ""}`}>
          <table>
            <thead>
              <tr>
                <th>Horodatage (UTC)</th>
                <th>Machine</th>
                <th>Artefact</th>
                <th>Événement</th>
              </tr>
            </thead>
            <tbody>
              {list.data?.items.map((e) => (
                <tr key={`${e.collection_id}-${e.id}`} className={`clickable${open?.id === e.id ? " selected" : ""}`} onClick={() => setOpen(e)}>
                  <td className="nowrap small mono">{e.ts ? e.ts.replace("T", " ").replace("Z", "") : "—"}</td>
                  <td className="nowrap">
                    <span className={`hostchip h${(hostIndex.get(e.collection_id) ?? 0) % 6}`}>{e.hostname || e.collection_name}</span>
                  </td>
                  <td className="small" style={{ maxWidth: 240, overflowWrap: "anywhere" }}>
                    {e.artifact}
                  </td>
                  <td className="small" style={{ overflowWrap: "anywhere" }}>
                    {e.message}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {list.data && (
        <Pager
          total={Math.min(list.data.total, maxDepth)}
          capped={list.data.total_capped || list.data.total > maxDepth}
          offset={offset}
          limit={limit}
          onChange={pager.go}
          onLimit={pager.setLimit}
          loading={list.loading}
        />
      )}
      {list.data && list.data.total > maxDepth && (
        <p className="muted small panel-body">
          La timeline fusionnée se parcourt sur {maxDepth.toLocaleString("fr-FR")} événements au plus : resserrez la période ou la recherche pour aller plus loin.
        </p>
      )}
      {open && (
        <Drawer title={<h2 style={{ overflowWrap: "anywhere" }}>{open.artifact}</h2>} onClose={() => setOpen(null)}>
          <div className="stack">
            <dl className="facts">
              <dt>Horodatage</dt>
              <dd>{fmtDate(open.ts)}</dd>
              <dt>Machine</dt>
              <dd>
                <Link to={`/collections/${open.collection_id}?tab=timeline`}>{open.hostname || open.collection_name}</Link>
              </dd>
            </dl>
            <div className="codebox">
              <pre style={{ whiteSpace: "pre-wrap" }}>{open.message}</pre>
            </div>
            <JsonView value={open.data} />
          </div>
        </Drawer>
      )}
    </section>
  );
}

/** Pivot: where and when an indicator appears, machine by machine. */
function CasePivot({
  caseId,
  initial,
  initialType,
  onTimeline,
}: {
  caseId: number;
  initial: string;
  initialType: string;
  onTimeline: (q: string) => void;
}) {
  const [q, setQ] = useState(initial);
  const [type, setType] = useState(initialType);
  const [run, setRun] = useState(initial ? { q: initial, type: initialType } : null);
  const res = useLoad(
    () =>
      run
        ? api.get<{ query: string; type: string; hosts: PivotHost[] }>(`/cases/${caseId}/search`, { q: run.q, type: run.type })
        : Promise.resolve(null),
    [caseId, run?.q, run?.type],
  );
  const hits = (res.data?.hosts ?? []).filter((h) => h.events + h.findings > 0);
  const quiet = (res.data?.hosts ?? []).filter((h) => h.events + h.findings === 0);
  const first = (h: PivotHost) => [h.events_first, h.findings_first].filter(Boolean).sort()[0] ?? null;
  const last = (h: PivotHost) => [h.events_last, h.findings_last].filter(Boolean).sort().reverse()[0] ?? null;
  return (
    <section className="panel">
      <form
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          setRun({ q, type });
        }}
      >
        <select value={type} onChange={(e) => setType(e.target.value)} aria-label="Type d'indicateur">
          <option value="auto">Type : deviner</option>
          <option value="">Texte libre (sous-chaîne)</option>
          {IOC_TYPES.filter((t) => t !== "string").map((t) => (
            <option key={t} value={t}>
              {iocTypeLabel[t]}
            </option>
          ))}
        </select>
        <input className="grow mono" autoFocus placeholder="IP, domaine, machine, URL, hash, clé de registre, compte…" value={q} onChange={(e) => setQ(e.target.value)} />
        <button className="primary" disabled={q.trim().length < 3}>
          Pivoter
        </button>
      </form>
      <div className="panel-body stack">
        <p className="muted small">
          Cherche l'indicateur dans les événements et les détections de chaque machine du dossier. Les types IP, domaine, hash et compte respectent les
          frontières : 10.1.2.3 ne trouve pas 10.1.2.30.
        </p>
        <ErrorNote error={res.error} />
        {res.loading && run && <p className="muted">Recherche en cours…</p>}
        {res.data && (
          <>
            <p>
              <span className="mono">{res.data.query}</span> ({res.data.type ? iocTypeLabel[res.data.type] ?? res.data.type : "texte libre"}) :{" "}
              <b>
                {hits.length} machine{hits.length > 1 ? "s" : ""} sur {res.data.hosts.length}
              </b>
              {hits.length > 0 && (
                <button className="small spacer" style={{ marginLeft: 12 }} onClick={() => onTimeline(res.data!.query)}>
                  Voir dans la timeline du dossier
                </button>
              )}
            </p>
            {hits.length > 0 && (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Machine</th>
                      <th className="num">Événements</th>
                      <th className="num">Détections</th>
                      <th>Première apparition</th>
                      <th>Dernière apparition</th>
                    </tr>
                  </thead>
                  <tbody>
                    {hits.map((h) => (
                      <tr key={h.collection_id}>
                        <td>
                          <Link to={`/collections/${h.collection_id}?tab=timeline`}>{h.hostname || h.collection_name}</Link>
                        </td>
                        <td className="num">{h.events.toLocaleString("fr-FR")}</td>
                        <td className="num">{h.findings.toLocaleString("fr-FR")}</td>
                        <td className="nowrap mono small">{fmtDate(first(h))}</td>
                        <td className="nowrap mono small">{fmtDate(last(h))}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {quiet.length > 0 && <p className="muted small">Absent de : {quiet.map((h) => h.hostname || h.collection_name).join(", ")}.</p>}
          </>
        )}
      </div>
    </section>
  );
}
