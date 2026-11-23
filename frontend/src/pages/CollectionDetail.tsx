import { useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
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
  sevLabel,
  useAction,
  useLoad,
} from "../components/ui";
import { Collection, Finding, Run, SEVERITIES, Severity, TimelineEvent } from "../types";
import { formatLabel } from "./Collections";

type Tab = "summary" | "findings" | "timeline" | "files";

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

function Summary({ c, reload }: { c: Collection; reload: () => void }) {
  const { can } = useAuth();
  const act = useAction();
  const [logRun, setLogRun] = useState<Run | null>(null);
  const outdated = Object.entries(c.outdated ?? {})
    .filter(([, v]) => v)
    .map(([k]) => k);
  const analyze = (engines: string[]) => act.run(() => api.post(`/collections/${c.id}/analyze`, { engines })).then(reload);
  return (
    <div className="stack">
      {outdated.length > 0 && (
        <div className="notice warn row">
          <span className="grow">
            Les règles ou moteurs de {outdated.map((e) => engineLabel[e] ?? e).join(", ")} ont été mis à jour depuis la dernière analyse.
          </span>
          {can("analyst") && (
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
            <h2>Détections</h2>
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
          {can("analyst") && c.status === "ready" && (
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
                        {(r.stats?.routine_access ?? 0).toLocaleString("fr-FR")} requêtes GET/HEAD réussies analysées mais non copiées
                        {r.stats?.duplicates ? `, ${r.stats.duplicates} journaux en double ignorés` : ""}
                      </div>
                    )}
                    {r.status === "done" && r.engine !== "timeline" && `${(r.stats?.detections ?? 0).toLocaleString("fr-FR")} détections`}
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
                    {can("analyst") && c.status === "ready" && !["queued", "running"].includes(r.status) && (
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

function Findings({ c }: { c: Collection }) {
  const [params, setParams] = useSearchParams();
  const [sev, setSev] = useState<Severity[]>(["critical", "high", "medium", "low"]);
  const [engine, setEngine] = useState("");
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [rule, setRule] = useState(params.get("rule") ?? "");
  const [offset, setOffset] = useState(0);
  const [mode, setMode] = useState<"rules" | "list">(params.get("rule") ? "list" : "rules");
  const [open, setOpen] = useState<Finding | null>(null);
  const limit = 100;

  useEffect(() => setOffset(0), [sev, engine, query, rule]);
  const list = useLoad(
    () =>
      api.get<{ total: number; items: Finding[] }>(`/collections/${c.id}/findings`, {
        severity: sev,
        engine,
        q: query,
        rule,
        limit,
        offset,
      }),
    [c.id, sev.join(), engine, query, rule, offset],
  );
  const summary = useLoad(
    () =>
      api.get<{ rule: string; engine: string; severity: Severity; count: number; first: string | null; last: string | null }[]>(
        `/collections/${c.id}/findings/summary`,
      ),
    [c.id],
  );

  const showRule = (r: string) => {
    setRule(r);
    setMode("list");
    params.set("rule", r);
    setParams(params, { replace: true });
  };

  return (
    <section className="panel">
      <div className="toolbar">
        <div className="segmented">
          <button className={mode === "rules" ? "on" : ""} onClick={() => setMode("rules")}>
            Par règle
          </button>
          <button className={mode === "list" ? "on" : ""} onClick={() => setMode("list")}>
            Toutes les détections
          </button>
        </div>
        {mode === "list" && (
          <>
            <div className="row" style={{ gap: 6 }}>
              {SEVERITIES.map((s) => (
                <label key={s} className="check small">
                  <input type="checkbox" checked={sev.includes(s)} onChange={() => setSev((x) => (x.includes(s) ? x.filter((y) => y !== s) : [...x, s]))} />
                  {sevLabel[s]}
                </label>
              ))}
            </div>
            <select value={engine} onChange={(e) => setEngine(e.target.value)}>
              <option value="">Tous les moteurs</option>
              <option value="hayabusa">Hayabusa</option>
              <option value="chainsaw">Chainsaw</option>
              <option value="yara">YARA</option>
              <option value="weblogs">Logs web (Sigma)</option>
            </select>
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
          </>
        )}
      </div>

      {mode === "rules" ? (
        summary.data && summary.data.length === 0 ? (
          <Empty title="Aucune détection">Les moteurs n'ont rien signalé sur cette collecte.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Sévérité</th>
                  <th>Règle</th>
                  <th>Moteur</th>
                  <th className="num">Occurrences</th>
                  <th>Première</th>
                  <th>Dernière</th>
                </tr>
              </thead>
              <tbody>
                {summary.data?.map((h, i) => (
                  <tr key={i} className="clickable" onClick={() => showRule(h.rule)}>
                    <td>
                      <SevBadge s={h.severity} />
                    </td>
                    <td>{h.rule}</td>
                    <td>{engineLabel[h.engine] ?? h.engine}</td>
                    <td className="num">{h.count.toLocaleString("fr-FR")}</td>
                    <td className="nowrap small">{fmtDate(h.first)}</td>
                    <td className="nowrap small">{fmtDate(h.last)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : (
        <>
          <ErrorNote error={list.error} />
          {list.data && list.data.items.length === 0 ? (
            <Empty title="Aucune détection pour ces filtres" />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Horodatage</th>
                    <th>Sévérité</th>
                    <th>Règle</th>
                    <th>Cible</th>
                    <th>Machine</th>
                    <th>Moteur</th>
                  </tr>
                </thead>
                <tbody>
                  {list.data?.items.map((f) => (
                    <tr key={f.id} className={`clickable${open?.id === f.id ? " selected" : ""}`} onClick={() => setOpen(f)}>
                      <td className="nowrap small">{fmtDate(f.ts)}</td>
                      <td>
                        <SevBadge s={f.severity} />
                      </td>
                      <td>{f.rule_title}</td>
                      <td className="mono small" style={{ maxWidth: 360, overflowWrap: "anywhere" }}>
                        {f.target}
                      </td>
                      <td>{f.host}</td>
                      <td>{engineLabel[f.engine] ?? f.engine}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {list.data && <Pager total={list.data.total} offset={offset} limit={limit} onChange={setOffset} />}
        </>
      )}
      {open && (
        <Drawer
          title={
            <div className="stack-s">
              <SevBadge s={open.severity} />
              <h2 style={{ overflowWrap: "anywhere" }}>{open.rule_title}</h2>
            </div>
          }
          onClose={() => setOpen(null)}
        >
          <div className="stack">
            <dl className="facts">
              <dt>Moteur</dt>
              <dd>{engineLabel[open.engine]}</dd>
              <dt>Horodatage</dt>
              <dd>{fmtDate(open.ts)}</dd>
              <dt>Machine</dt>
              <dd>{open.host || "—"}</dd>
              <dt>Cible</dt>
              <dd className="mono small">{open.target}</dd>
              <dt>Identifiant</dt>
              <dd className="mono small">{open.rule_id || "—"}</dd>
            </dl>
            <JsonView value={open.data} />
          </div>
        </Drawer>
      )}
    </section>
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
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<TimelineEvent | null>(null);
  const limit = 200;
  const arts = useLoad(
    () => api.get<{ artifact: string; count: number; dated: number }[]>(`/collections/${c.id}/artifacts`),
    [c.id],
  );
  useEffect(() => setOffset(0), [query, artifact, from, to, dated, order]);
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
    [c.id, query, artifact, from, to, dated, order, offset],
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
      {list.data && list.data.items.length === 0 ? (
        <Empty title="Aucun événement pour ces filtres" />
      ) : (
        <div className="table-wrap">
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
      {list.data && <Pager total={list.data.total} capped={list.data.total_capped} offset={offset} limit={limit} onChange={setOffset} />}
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
  const { can } = useAuth();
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
                    ) : can("analyst") ? (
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

export default function CollectionDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "summary";
  const act = useAction();
  const { data, error, reload } = useLoad(() => api.get<Collection>(`/collections/${id}`), [id], {
    pollMs: 3000,
    pollWhile: (d) => ["uploading", "uploaded", "extracting"].includes(d.status) || d.active_runs > 0,
  });
  if (!data) return <ErrorNote error={error} />;
  const c = data;
  const setTab = (t: Tab) => {
    params.set("tab", t);
    if (t !== "findings") params.delete("rule");
    setParams(params);
  };
  const total = Object.values(c.findings).reduce((a, b) => a + (b ?? 0), 0);
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/collections" className="small">
            Collectes
          </Link>
          <h1>{c.name}</h1>
          <p>
            {c.hostname || "Machine inconnue"} — {formatLabel[c.format] ?? c.format}
            {c.case_name && (
              <>
                {" "}
                — dossier <Link to={`/cases/${c.case_id}`}>{c.case_name}</Link>
              </>
            )}
          </p>
        </div>
        <div className="spacer row">
          {c.status === "ready" && c.active_runs > 0 ? <Status s="running" label="Analyse en cours" /> : <Status s={c.status} />}
          {can("analyst") && (
            <button
              onClick={() =>
                window.confirm("Ré-extraire l'archive et relancer toutes les analyses ?") &&
                act.run(() => api.post(`/collections/${c.id}/analyze`, { reingest: true })).then(reload)
              }
            >
              Ré-extraire
            </button>
          )}
          {can("analyst") && (
            <button
              className="danger"
              onClick={() =>
                window.confirm("Supprimer la collecte, ses fichiers et ses résultats ?") &&
                act.run(() => api.del(`/collections/${c.id}`)).then(() => nav("/collections"))
              }
            >
              Supprimer
            </button>
          )}
        </div>
      </div>
      <ErrorNote error={act.error} />
      {c.status === "failed" && (
        <div className="notice err">
          <b>L'extraction a échoué.</b> {c.error}
        </div>
      )}
      <div className="tabs" role="tablist">
        <button className={tab === "summary" ? "on" : ""} onClick={() => setTab("summary")}>
          Résumé
        </button>
        <button className={tab === "findings" ? "on" : ""} onClick={() => setTab("findings")}>
          Détections ({total.toLocaleString("fr-FR")})
        </button>
        <button className={tab === "timeline" ? "on" : ""} onClick={() => setTab("timeline")}>
          Timeline ({c.events.toLocaleString("fr-FR")})
        </button>
        <button className={tab === "files" ? "on" : ""} onClick={() => setTab("files")}>
          Fichiers
        </button>
      </div>
      {tab === "summary" && <Summary c={c} reload={reload} />}
      {tab === "findings" && <Findings c={c} />}
      {tab === "timeline" && <Timeline c={c} />}
      {tab === "files" && <Files c={c} />}
    </div>
  );
}
