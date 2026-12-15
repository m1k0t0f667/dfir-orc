import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { DeleteCaseDialog, DeletionsPanel } from "../components/Deletions";
import FindingsPanel from "../components/Findings";
import { Drawer, Empty, ErrorNote, JsonView, Modal, Pager, fmtDate, iocTypeLabel, useAction, useLoad, usePager } from "../components/ui";
import { Case, CaseEvent, Collection, IOC_TYPES, PivotHost } from "../types";
import { CollectionsTable } from "./Collections";
import { CollectorsTable } from "./Collectors";
import { CaseStack } from "./CaseStack";
import { IocPanel } from "./Iocs";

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

export default function Cases() {
  const { can } = useAuth();
  const nav = useNavigate();
  const [creating, setCreating] = useState(false);
  const { data, error } = useLoad(() => api.get<Case[]>("/cases"), []);
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Dossiers</h1>
        </div>
        {can("analyst") && (
          <button className="primary spacer" onClick={() => setCreating(true)}>
            Nouveau dossier
          </button>
        )}
      </div>
      <ErrorNote error={error} />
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
                  <tr key={c.id} className="clickable" onClick={() => nav(`/cases/${c.id}`)}>
                    <td>
                      <Link to={`/cases/${c.id}`}>{c.name}</Link>
                      {c.description && <div className="muted small">{c.description.slice(0, 120)}</div>}
                    </td>
                    <td>
                      <span className={`badge ${c.status === "open" ? "warn" : ""}`}>{c.status === "open" ? "Ouvert" : "Clos"}</span>
                    </td>
                    <td className="num">{c.collections}</td>
                    <td className="num">{c.collectors}</td>
                    <td className="num">{c.critical ? <span className="sev sev-critical">{c.critical}</span> : "—"}</td>
                    <td className="num">{c.high ? <span className="sev sev-high">{c.high}</span> : "—"}</td>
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
      {can("analyst") && <DeletionsPanel />}
      {creating && <CaseDialog onClose={() => setCreating(false)} onSaved={(c) => nav(`/cases/${c.id}`)} />}
    </div>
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
  const { can } = useAuth();
  const nav = useNavigate();
  const [editing, setEditing] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as CaseTab) || "overview";
  const setTab = (t: CaseTab) => {
    params.set("tab", t);
    params.delete("q");
    params.delete("type");
    params.delete("rule");
    setParams(params);
  };
  const pivot = (q: string, type: string) => {
    params.set("tab", "pivot");
    params.set("q", q);
    params.set("type", type);
    setParams(params);
  };
  const { data, error, reload } = useLoad(() => api.get<Case>(`/cases/${id}`), [id]);
  const colls = useLoad(() => api.get<Collection[]>("/collections", { case_id: id }), [id]);
  const hosts = (colls.data ?? []).map((c) => ({ id: c.id, label: c.hostname || c.name }));
  const act = useAction();
  if (!data) return <ErrorNote error={error} />;
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/cases" className="small">
            Dossiers
          </Link>
          <h1>{data.name}</h1>
          {data.description && <p>{data.description}</p>}
        </div>
        <div className="spacer row">
          <a className="btn" href={`/api/cases/${id}/report`} target="_blank" rel="noopener" title="Détections confirmées, chronologie, IOC et versions ; imprimable en PDF">
            Rapport d'incident
          </a>
          <a className="btn" href={`/api/cases/${id}/report?format=md`} title="Rapport au format Markdown">
            Markdown
          </a>
          <button onClick={() => setExporting(true)} title="IOC du dossier pour MISP ou STIX 2.1">
            Exporter les IOC
          </button>
          {can("analyst") && (
            <>
              <button onClick={() => setEditing(true)}>Modifier</button>
              <button
                onClick={() =>
                  act.run(() => api.patch(`/cases/${id}`, { status: data.status === "open" ? "closed" : "open" })).then(reload)
                }
              >
                {data.status === "open" ? "Clore le dossier" : "Rouvrir le dossier"}
              </button>
              <Link className="btn" to={`/collections?case_id=${id}`}>
                Importer une collecte
              </Link>
              <Link className="btn primary" to={`/collectors/new?case_id=${id}`}>
                Créer un collecteur
              </Link>
            </>
          )}
          {can("admin") && (
            <button className="danger" onClick={() => setDeleting(true)}>
              Supprimer
            </button>
          )}
        </div>
      </div>
      <ErrorNote error={act.error} />
      <div className="tabs" role="tablist">
        {(Object.keys(caseTabs) as CaseTab[]).map((t) => (
          <button key={t} className={tab === t ? "on" : ""} onClick={() => setTab(t)}>
            {caseTabs[t]}
            {t === "findings" && data.critical + data.high > 0 ? ` (${data.critical + data.high} critiques/élevées)` : ""}
          </button>
        ))}
      </div>
      {tab === "overview" && (
        <>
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
        </>
      )}
      {tab === "findings" && <FindingsPanel scope={{ caseId: Number(id) }} hosts={hosts} />}
      {tab === "timeline" && <CaseTimeline caseId={Number(id)} hosts={hosts} initialQuery={params.get("q") ?? ""} />}
      {tab === "pivot" && (
        <CasePivot
          caseId={Number(id)}
          initial={params.get("q") ?? ""}
          initialType={params.get("type") ?? "auto"}
          onTimeline={(q) => {
            params.set("tab", "timeline");
            params.set("q", q);
            setParams(params);
          }}
        />
      )}
      {tab === "rare" && <CaseStack caseId={Number(id)} onPivot={(q) => pivot(q, "")} />}
      {tab === "iocs" && <IocPanel caseId={Number(id)} onPivot={pivot} />}
      {deleting && <DeleteCaseDialog c={data} onClose={() => setDeleting(false)} onDone={() => nav("/cases")} />}
      {exporting && <ExportDialog caseId={id!} onClose={() => setExporting(false)} />}
      {editing && (
        <CaseDialog
          initial={data}
          onClose={() => setEditing(false)}
          onSaved={() => {
            setEditing(false);
            reload();
          }}
        />
      )}
    </div>
  );
}

type CaseTab = "overview" | "findings" | "timeline" | "pivot" | "rare" | "iocs";
const caseTabs: Record<CaseTab, string> = {
  overview: "Vue d'ensemble",
  findings: "Détections",
  timeline: "Timeline du dossier",
  pivot: "Pivot",
  rare: "Valeurs rares",
  iocs: "IOC",
};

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
