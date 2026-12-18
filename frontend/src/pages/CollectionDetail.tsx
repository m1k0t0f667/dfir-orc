import { useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api } from "../api";
import FindingsPanel from "../components/Findings";
import { Icon } from "../components/icons";
import { Menu, MenuItem } from "../components/Menu";
import { Pane, PaneHead } from "../components/Shell";
import { CaseSelect } from "../components/CaseSelect";
import {
  Drawer,
  Empty,
  ErrorNote,
  JsonView,
  Modal,
  Pager,
  Seal,
  SevBadge,
  SevBar,
  Status,
  engineLabel,
  fmtDate,
  fmtSize,
  osLabel,
  useAction,
  useLoad,
  usePager,
} from "../components/ui";
import { Collection, Run, SEVERITIES, TimelineEvent } from "../types";
import { formatLabel } from "./Collections";
import CollectionReportView from "./CollectionReport";
import HttpRequests from "./HttpRequests";
import Processes, { processSourceLabel } from "./Processes";
import { useWorkspace, useCan } from "../workspace";

type Tab = "summary" | "report" | "findings" | "timeline" | "processes" | "http" | "files";

type MemoryImage = { file: string; os: string; kernel?: string; hostname?: string; plugins?: Record<string, number>; errors?: Record<string, string> };
const memoryOS: Record<string, string> = { windows: "Windows", linux: "Linux", mac: "macOS" };

function RunLog({ cid, run, onClose }: { cid: number; run: Run; onClose: () => void }) {
  const { data } = useLoad(() => api.get<Run>(`/collections/${cid}/runs/${run.id}`), [run.id]);
  return (
    <Modal title={`Journal — ${engineLabel[run.engine] ?? run.engine}`} onClose={onClose} wide>
      <div className="stack-s">
        {data?.error && <div className="notice err">{data.error}</div>}
        <div className="codebox">
          <pre>{data?.log || "(vide)"}</pre>
        </div>
      </div>
    </Modal>
  );
}

/** Password-protected archives left aside at import (GetThis_Protected.7z, GetSamples.7z...), ADR 0014. */
function ProtectedArchives({ c, reload }: { c: Collection; reload: () => void }) {
  const can = useCan();
  const act = useAction();
  const [password, setPassword] = useState("");
  const locked: string[] = c.meta?.protected_archives ?? [];
  const unlocked: string[] = c.meta?.unlocked_archives ?? [];
  const failure: string | undefined = c.meta?.unlock_error;
  if (c.status === "extracting" && locked.length > 0) {
    return <div className="notice">Extraction des archives protégées en cours ; les analyses seront relancées ensuite.</div>;
  }
  if (locked.length === 0) {
    return unlocked.length > 0 ? (
      <div className="notice ok" title={unlocked.join("\n")}>
        Archive{unlocked.length > 1 ? "s" : ""} protégée{unlocked.length > 1 ? "s" : ""} extraite{unlocked.length > 1 ? "s" : ""} et analysée
        {unlocked.length > 1 ? "s" : ""} : {unlocked.map((a) => a.split("/").pop()).join(", ")}.
      </div>
    ) : null;
  }
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    act.run(() => api.post(`/collections/${c.id}/unlock`, { password })).then((r) => {
      if (r !== undefined) {
        setPassword("");
        reload();
      }
    });
  };
  return (
    <div className={`notice ${failure ? "err" : "warn"} stack-s`}>
      <div>
        <b>Archive protégée non extraite</b> :{" "}
        <span className="mono" title={locked.join("\n")}>
          {locked.map((a) => a.split("/").pop()).join(", ")}
        </span>
        . Elle a son propre mot de passe (artefacts sensibles de GetThis) ; le reste de la collecte est analysé sans elle.
      </div>
      {failure && <div>Dernière tentative : {failure}.</div>}
      {can("collections.write") && c.status === "ready" && (
        <form className="row" onSubmit={submit}>
          <input
            type="password"
            autoComplete="off"
            placeholder="Mot de passe de l'archive"
            aria-label="Mot de passe de l'archive protégée"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <button className="primary" disabled={act.busy || password === ""}>
            Extraire et analyser
          </button>
          <span className="small muted">Le mot de passe n'est pas conservé.</span>
        </form>
      )}
      <ErrorNote error={act.error} />
    </div>
  );
}

function Summary({ c, reload }: { c: Collection; reload: () => void }) {
  const can = useCan();
  const act = useAction();
  const [logRun, setLogRun] = useState<Run | null>(null);
  const outdated = Object.entries(c.outdated ?? {})
    .filter(([, v]) => v)
    .map(([k]) => k);
  const analyze = (engines: string[]) => act.run(() => api.post(`/collections/${c.id}/analyze`, { engines })).then(reload);
  return (
    <div className="stack">
      <ProtectedArchives c={c} reload={reload} />
      {outdated.length > 0 && (
        <div className="notice warn row">
          <span className="grow">
            Les règles ou moteurs de {outdated.map((e) => engineLabel[e] ?? e).join(", ")} ont été mis à jour depuis la dernière analyse.
          </span>
          {can("collections.write") && (
            <button className="primary small" disabled={act.busy} onClick={() => analyze(outdated)}>
              Relancer avec les nouvelles règles
            </button>
          )}
        </div>
      )}
      <ErrorNote error={act.error} />
      <div className="grid-2">
        <section className="panel">
          <div className="panel-head">
            <h2>Collecte</h2>
          </div>
          <div className="panel-body">
            <dl className="facts">
              <dt>Machine</dt>
              <dd>{c.hostname || "—"}</dd>
              <dt>Système</dt>
              <dd>{osLabel[c.os] ?? (c.os || "—")}</dd>
              <dt>Format</dt>
              <dd>{formatLabel[c.format] ?? c.format}</dd>
              <dt>Fichier</dt>
              <dd className="mono">{c.original_filename}</dd>
              <dt>Taille</dt>
              <dd>{fmtSize(c.size)}</dd>
              <dt>SHA-256</dt>
              <dd className="mono small">{c.sha256}</dd>
              <dt>Importée</dt>
              <dd>
                {fmtDate(c.created_at)} par {c.uploaded_by}
              </dd>
              <dt>Événements</dt>
              <dd>{c.events.toLocaleString("fr-FR")}</dd>
              {c.meta?.sealed_with && (
                <>
                  <dt>Scellée</dt>
                  <dd>déchiffrée avec « {c.meta?.sealed_with} »</dd>
                </>
              )}
              {c.meta?.skipped_dir_links > 0 && (
                <>
                  <dt>Extraction</dt>
                  <dd title={(c.meta?.skipped_dir_links_paths ?? []).join("\n")}>
                    liens symboliques vers dossier ignorés : {c.meta?.skipped_dir_links} (les fichiers atteints par ces liens sont conservés)
                  </dd>
                </>
              )}
            </dl>
          </div>
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Détections ouvertes</h2>
          </div>
          <div className="panel-body stack">
            <SevBar counts={c.findings} />
            <div className="stack-s">
              {SEVERITIES.map((s) => (
                <div key={s} className="row">
                  <SevBadge s={s} />
                  <span className="spacer">
                    <b>{(c.findings[s] ?? 0).toLocaleString("fr-FR")}</b>
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h2>Analyses</h2>
          {can("collections.write") && c.status === "ready" && (
            <button className="small spacer" disabled={act.busy} onClick={() => analyze([])}>
              Tout relancer
            </button>
          )}
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Moteur</th>
                <th>État</th>
                <th>Résultat</th>
                <th>Versions utilisées</th>
                <th>Terminé</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(c.runs ?? []).map((r) => (
                <tr key={r.id}>
                  <td>
                    <b>{engineLabel[r.engine] ?? r.engine}</b>
                  </td>
                  <td>
                    <div className="row" style={{ gap: 6 }}>
                      <Status s={r.status} />
                      {c.outdated?.[r.engine] && <span className="badge warn">Règles plus récentes</span>}
                    </div>
                  </td>
                  <td className="small">
                    {r.status === "failed" && <span style={{ color: "var(--err)" }}>{r.error.split("\n")[0]}</span>}
                    {r.status === "skipped" && <span className="muted">{r.stats?.skipped}</span>}
                    {r.status === "done" && r.engine === "timeline" && `${(r.stats?.events ?? 0).toLocaleString("fr-FR")} événements`}
                    {r.status === "done" && r.engine === "weblogs" && (
                      <div className="muted">
                        {r.stats?.files} journaux, {(r.stats?.access_lines ?? 0).toLocaleString("fr-FR")} lignes d'accès,{" "}
                        {(r.stats?.error_lines ?? 0).toLocaleString("fr-FR")} lignes d'erreur, {r.stats?.rules} règles — heure des erreurs :{" "}
                        {r.stats?.error_log_time}
                        <br />
                        {(r.stats?.events ?? 0).toLocaleString("fr-FR")} lignes dans la timeline,{" "}
                        {r.stats?.requests !== undefined
                          ? `${(r.stats.requests as number).toLocaleString("fr-FR")} requêtes dans la vue Requêtes HTTP${r.stats.requests_capped ? " (plafond atteint)" : ""}`
                          : `${(r.stats?.routine_access ?? 0).toLocaleString("fr-FR")} requêtes GET/HEAD réussies analysées mais non copiées`}
                        {r.stats?.duplicates ? `, ${r.stats.duplicates} journaux en double ignorés` : ""}
                      </div>
                    )}
                    {r.status === "done" && r.engine === "memory" && (
                      <div className="muted">
                        {((r.stats?.images ?? []) as MemoryImage[]).map((im) => (
                          <div key={im.file}>
                            <code>{im.file}</code> — {memoryOS[im.os] ?? im.os}
                            {im.hostname ? `, machine ${im.hostname}` : ""}
                            {im.kernel ? ` (${im.kernel})` : ""} :{" "}
                            {Object.values(im.plugins ?? {})
                              .reduce((a, b) => a + b, 0)
                              .toLocaleString("fr-FR")}{" "}
                            lignes sur {Object.keys(im.plugins ?? {}).length} plugins
                            {Object.entries(im.errors ?? {}).map(([p, e]) => (
                              <div key={p} style={{ color: "var(--err)" }}>
                                {p} : {e}
                              </div>
                            ))}
                          </div>
                        ))}
                        {(r.stats?.events ?? 0).toLocaleString("fr-FR")} lignes dans la timeline, {r.stats?.detections ?? 0} détections
                      </div>
                    )}
                    {r.status === "done" && r.engine === "linuxlogs" && (
                      <div className="muted">
                        {r.stats?.files} journaux,{" "}
                        {Object.values((r.stats?.lines ?? {}) as Record<string, number>)
                          .reduce((a, b) => a + b, 0)
                          .toLocaleString("fr-FR")}{" "}
                        lignes, {r.stats?.rules} règles — heure syslog : {r.stats?.syslog_time}
                        <br />
                        {(r.stats?.events ?? 0).toLocaleString("fr-FR")} lignes dans la timeline
                        {r.stats?.audit_not_copied
                          ? `, ${r.stats.audit_not_copied.toLocaleString("fr-FR")} enregistrements auditd analysés mais non copiés`
                          : ""}
                        {r.stats?.duplicates ? `, ${r.stats.duplicates} journaux en double ignorés` : ""}
                        {r.stats?.timeline_full ? " — timeline pleine, lignes suivantes non copiées" : ""}
                      </div>
                    )}
                    {r.status === "done" && r.engine === "processes" && (
                      <div className="muted">
                        {(r.stats?.processes ?? 0).toLocaleString("fr-FR")} processus ({(r.stats?.linked ?? 0).toLocaleString("fr-FR")} rattachés
                        à leur parent, {(r.stats?.inferred ?? 0).toLocaleString("fr-FR")} parents déduits), {r.stats?.flagged ?? 0} signalés — sources :{" "}
                        {Object.entries((r.stats?.records ?? {}) as Record<string, number>)
                          .map(([k, v]) => `${processSourceLabel[k] ?? k} ${v.toLocaleString("fr-FR")}`)
                          .join(", ")}
                      </div>
                    )}
                    {r.status === "done" && r.engine !== "timeline" && `${(r.stats?.detections ?? 0).toLocaleString("fr-FR")} détections`}
                    {r.status === "done" && r.engine === "ioc" && (
                      <div className="muted">
                        {r.stats?.iocs ?? 0} IOC cherchés, {r.stats?.iocs_matched ?? 0} trouvés
                        {r.stats?.truncated ? ` (${r.stats.truncated} plafonnés à 500 correspondances)` : ""}
                      </div>
                    )}
                  </td>
                  <td>
                    <div className="row" style={{ gap: 6 }}>
                      {Object.entries(r.source_versions ?? {})
                        .filter(([k]) => k !== "parser")
                        .map(([k, v]) => (
                          <Seal key={k} k={k} v={v} stale={c.outdated?.[r.engine]} />
                        ))}
                    </div>
                  </td>
                  <td className="nowrap small">{fmtDate(r.finished_at)}</td>
                  <td className="nowrap">
                    <button className="small ghost" onClick={() => setLogRun(r)}>
                      Journal
                    </button>
                    {can("collections.write") && c.status === "ready" && !["queued", "running"].includes(r.status) && (
                      <button className="small" onClick={() => analyze([r.engine])}>
                        Relancer
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      {c.meta && Object.keys(c.meta).length > 0 && (
        <section className="panel">
          <div className="panel-head">
            <h2>Métadonnées</h2>
          </div>
          <div className="panel-body">
            <JsonView value={c.meta} />
          </div>
        </section>
      )}
      {logRun && <RunLog cid={c.id} run={logRun} onClose={() => setLogRun(null)} />}
    </div>
  );
}

function Timeline({ c }: { c: Collection }) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [artifact, setArtifact] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [dated, setDated] = useState(true);
  const [order, setOrder] = useState<"asc" | "desc">("asc");
  const [open, setOpen] = useState<TimelineEvent | null>(null);
  const pager = usePager("timeline", 200, [c.id, query, artifact, from, to, dated, order]);
  const { offset, limit } = pager;
  const arts = useLoad(
    () => api.get<{ artifact: string; count: number; dated: number }[]>(`/collections/${c.id}/artifacts`),
    [c.id],
  );
  const list = useLoad(
    () =>
      api.get<{ total: number; total_capped: boolean; items: TimelineEvent[] }>(`/collections/${c.id}/timeline`, {
        q: query,
        artifact: artifact ? [artifact] : undefined,
        from,
        to,
        dated: dated ? "1" : "",
        order,
        limit,
        offset,
      }),
    [c.id, query, artifact, from, to, dated, order, offset, limit],
  );
  if (c.events === 0 && !c.active_runs)
    return (
      <section className="panel">
        <Empty title="Timeline vide">Aucun résultat d'artefact exploitable n'a été trouvé dans cette collecte.</Empty>
      </section>
    );
  return (
    <section className="panel">
      <div className="toolbar">
        <select value={artifact} onChange={(e) => setArtifact(e.target.value)} style={{ maxWidth: 340 }}>
          <option value="">Tous les artefacts ({arts.data?.length ?? 0})</option>
          {arts.data?.map((a) => (
            <option key={a.artifact} value={a.artifact}>
              {a.artifact} ({a.count.toLocaleString("fr-FR")})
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
          Événements datés uniquement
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
          <input className="grow" placeholder="Rechercher dans les événements" value={q} onChange={(e) => setQ(e.target.value)} />
          <button>Rechercher</button>
        </form>
      </div>
      <ErrorNote error={list.error} />
      {list.data && list.data.items.length > 0 && (
        <Pager compact total={list.data.total} capped={list.data.total_capped} offset={offset} limit={limit} onChange={pager.go} loading={list.loading} />
      )}
      {list.data && list.data.items.length === 0 ? (
        <Empty title="Aucun événement pour ces filtres" />
      ) : (
        <div ref={pager.anchor} className={`table-wrap${list.loading ? " is-loading" : ""}`}>
          <table>
            <thead>
              <tr>
                <th>Horodatage (UTC)</th>
                <th>Artefact</th>
                <th>Événement</th>
              </tr>
            </thead>
            <tbody>
              {list.data?.items.map((e) => (
                <tr key={e.id} className={`clickable${open?.id === e.id ? " selected" : ""}`} onClick={() => setOpen(e)}>
                  <td className="nowrap small mono">{e.ts ? e.ts.replace("T", " ").replace("Z", "") : "—"}</td>
                  <td className="small" style={{ maxWidth: 260, overflowWrap: "anywhere" }}>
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
          total={list.data.total}
          capped={list.data.total_capped}
          offset={offset}
          limit={limit}
          onChange={pager.go}
          onLimit={pager.setLimit}
          loading={list.loading}
        />
      )}
      {open && (
        <Drawer title={<h2 style={{ overflowWrap: "anywhere" }}>{open.artifact}</h2>} onClose={() => setOpen(null)}>
          <div className="stack">
            <dl className="facts">
              <dt>Horodatage</dt>
              <dd>{fmtDate(open.ts)}</dd>
            </dl>
            <JsonView value={open.data} />
          </div>
        </Drawer>
      )}
    </section>
  );
}

function Files({ c }: { c: Collection }) {
  const can = useCan();
  const [path, setPath] = useState("");
  const { data, error } = useLoad(
    () => api.get<{ name: string; path: string; dir: boolean; size: number; mod_time: string }[]>(`/collections/${c.id}/files`, { path }),
    [c.id, path],
  );
  const crumbs = path ? path.split("/") : [];
  return (
    <section className="panel">
      <div className="toolbar small">
        <button className="ghost small" onClick={() => setPath("")}>
          racine
        </button>
        {crumbs.map((p, i) => (
          <span key={i} className="row" style={{ gap: 4 }}>
            /
            <button className="ghost small" onClick={() => setPath(crumbs.slice(0, i + 1).join("/"))}>
              {decodeURIComponent(p)}
            </button>
          </span>
        ))}
      </div>
      <ErrorNote error={error} />
      {data && data.length === 0 ? (
        <Empty title="Dossier vide" />
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Nom</th>
                <th className="num">Taille</th>
                <th>Modifié</th>
              </tr>
            </thead>
            <tbody>
              {data?.map((f) => (
                <tr key={f.path} className={f.dir ? "clickable" : ""} onClick={() => f.dir && setPath(f.path)}>
                  <td className="mono small" style={{ overflowWrap: "anywhere" }}>
                    {f.dir ? (
                      <b>{f.name}/</b>
                    ) : can("evidence.download") ? (
                      <a href={`/api/collections/${c.id}/files/download?path=${encodeURIComponent(f.path)}`}>{f.name}</a>
                    ) : (
                      f.name
                    )}
                  </td>
                  <td className="num small">{f.dir ? "" : fmtSize(f.size)}</td>
                  <td className="nowrap small">{fmtDate(f.mod_time)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

const tabs: Record<Tab, string> = { summary: "Résumé", report: "Bilan", findings: "Détections", timeline: "Timeline", processes: "Processus", http: "Requêtes HTTP", files: "Fichiers" };

function MoveDialog({ c, onClose, onDone }: { c: Collection; onClose: () => void; onDone: () => void }) {
  const [to, setTo] = useState("");
  const act = useAction();
  return (
    <Modal
      title="Déplacer la collecte"
      onClose={onClose}
      footer={
        <button
          className="primary"
          disabled={!to || act.busy}
          onClick={() => act.run(() => api.patch<Collection>(`/collections/${c.id}`, { case_id: Number(to) })).then((r) => r && onDone())}
        >
          Déplacer
        </button>
      }
    >
      <div className="stack">
        <p>
          Les fichiers, la timeline, les détections et leur tri quittent « {c.case_name} » sans y laisser de copie. Les IOC du nouveau dossier
          sont ensuite cherchés dans la collecte, qui reste indisponible pendant le déplacement.
        </p>
        <CaseSelect label="Nouveau dossier" value={to} onChange={setTo} except={c.case_id} perm="collections.write" />
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

export default function CollectionDetail() {
  const { id } = useParams();
  const can = useCan();
  const nav = useNavigate();
  const { enter, setInCollection, reload: reloadCases } = useWorkspace();
  const [choosing, setChoosing] = useState(false);
  const [params, setParams] = useSearchParams();
  const asked = params.get("tab") ?? "";
  const tab: Tab = asked in tabs ? (asked as Tab) : "summary";
  const act = useAction();
  const { data, error, reload } = useLoad(() => api.get<Collection>(`/collections/${id}`), [id], {
    pollMs: 3000,
    pollWhile: (d) => ["uploading", "uploaded", "extracting", "moving"].includes(d.status) || d.active_runs > 0,
  });
  // A collection is worked on inside its case: the sidebar follows.
  const caseId = data?.case_id;
  useEffect(() => {
    if (!caseId) return;
    enter(caseId);
    setInCollection(true);
    return () => setInCollection(false);
  }, [caseId, enter, setInCollection]);
  const moving = data?.status === "moving";
  useEffect(() => {
    if (moving) return reloadCases; // counters of both cases, once it is over
  }, [moving, reloadCases]);
  const back = caseId ? { to: `/cases/${caseId}`, label: "Machines et collectes du dossier" } : { to: "/collections", label: "Toutes les collectes" };
  if (!data || data.id !== Number(id))
    return (
      <Pane head={<PaneHead title="Collecte" back={back} />}>
        <ErrorNote error={error} />
      </Pane>
    );
  const c = data;
  const total = Object.values(c.findings).reduce((a, b) => a + (b ?? 0), 0);
  const counts: Partial<Record<Tab, number>> = { findings: total, timeline: c.events };
  const actions: MenuItem[] = [
    {
      label: "Ré-extraire et relancer les analyses…",
      onSelect: () =>
        window.confirm("Ré-extraire l'archive et relancer toutes les analyses ?") &&
        act.run(() => api.post(`/collections/${c.id}/analyze`, { reingest: true })).then(reload),
    },
    { label: "Déplacer vers un autre dossier…", onSelect: () => setChoosing(true) },
    "separator",
    {
      label: "Supprimer la collecte…",
      danger: true,
      onSelect: () =>
        window.confirm("Supprimer définitivement la collecte, ses fichiers et ses résultats ? Les analyses en cours sont arrêtées.") &&
        act.run(() => api.del(`/collections/${c.id}`).then(() => true)).then((ok) => ok && nav(back.to)),
    },
  ];
  const head = (
    <>
      <PaneHead title={c.name} back={back}>
        <span className="muted ellipsis">
          {c.hostname || "Machine inconnue"}, {formatLabel[c.format] ?? c.format}
        </span>
        <span className="spacer" />
        {c.status === "ready" && c.active_runs > 0 ? <Status s="running" label="Analyse en cours" /> : <Status s={c.status} />}
        {can("collections.write") && !moving && (
          <Menu label="Actions de la collecte" items={actions}>
            <Icon n="more" />
          </Menu>
        )}
      </PaneHead>
      <nav className="pane-bar tabs" aria-label="Vues de la collecte">
        {(Object.keys(tabs) as Tab[]).map((t) => (
          <button key={t} className={tab === t ? "on" : ""} aria-current={tab === t ? "page" : undefined} onClick={() => setParams({ tab: t })}>
            {tabs[t]}
            {!!counts[t] && <span className="count">{counts[t]!.toLocaleString("fr-FR")}</span>}
          </button>
        ))}
      </nav>
      {choosing && (
        <MoveDialog
          c={c}
          onClose={() => setChoosing(false)}
          onDone={() => {
            setChoosing(false);
            reload();
          }}
        />
      )}
    </>
  );
  if (tab === "findings")
    return (
      <FindingsPanel
        key={c.id}
        scope={{ collectionId: c.id, caseId: c.case_id }}
        head={
          <>
            {head}
            <ErrorNote error={act.error} />
          </>
        }
      />
    );
  return (
    <Pane head={head} flush={tab !== "summary"}>
      <ErrorNote error={act.error} />
      {c.status === "failed" && (
        <div className="notice err">
          <b>L'extraction a échoué.</b> {c.error}
        </div>
      )}
      {c.status !== "failed" && c.error && <div className="notice warn">{c.error}</div>}
      {tab === "summary" && <Summary c={c} reload={reload} />}
      {tab === "report" && (c.status === "ready" ? <CollectionReportView c={c} /> : <Empty title="Bilan disponible une fois la collecte extraite" />)}
      {tab === "timeline" && <Timeline c={c} />}
      {tab === "processes" && <Processes key={params.get("node") ?? ""} c={c} node={params.get("node") ? Number(params.get("node")) : undefined} />}
      {tab === "http" && <HttpRequests c={c} />}
      {tab === "files" && <Files c={c} />}
    </Pane>
  );
}
