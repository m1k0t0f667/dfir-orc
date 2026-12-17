import { useState } from "react";
import { api } from "../api";
import { Drawer, Empty, ErrorNote, Pager, fmtDate, fmtSize, useLoad, usePager } from "../components/ui";
import { Collection } from "../types";

// HTTP investigation view: every access log request (ADR 0028).

type Req = {
  id: number;
  ts: string | null;
  tz_known: boolean;
  server: string;
  site?: string;
  vhost?: string;
  server_ip?: string;
  client_ip: string;
  username?: string;
  method: string;
  uri_stem: string;
  uri_query?: string;
  status: number | null;
  bytes_out: number | null;
  bytes_in: number | null;
  time_taken: number | null;
  user_agent?: string;
  referer?: string;
  flagged: boolean;
  file: string;
  line: number;
};

type IPStat = {
  ip: string;
  count: number;
  first: string | null;
  last: string | null;
  errors: number;
  writes: number;
  flagged: number;
  uris: number;
  bytes_out: number;
  agents: number;
};
type URIStat = { uri: string; count: number; ips: number; errors: number; writes: number; flagged: number; first: string | null };
type Count = { key: string; count: number };
type Bucket = { t: string; count: number; errors: number; flagged: number };

type Stats = {
  run_id: number;
  total?: number;
  first?: string | null;
  last?: string | null;
  ips?: IPStat[];
  ip_count?: number;
  uris?: URIStat[];
  statuses?: Count[];
  methods?: Count[];
  agents?: Count[];
  sites?: Count[];
  unit?: "hour" | "day";
  histogram?: Bucket[];
};

type Filters = { q: string; ip: string; uri: string; method: string; status: string; ua: string; site: string; flagged: boolean; from: string; to: string };

const noFilters: Filters = { q: "", ip: "", uri: "", method: "", status: "", ua: "", site: "", flagged: false, from: "", to: "" };

const filterLabels: Record<keyof Filters, string> = {
  q: "URL contient",
  ip: "IP",
  uri: "URL",
  method: "Méthode",
  status: "Code",
  ua: "User-Agent",
  site: "Site",
  flagged: "Signalées",
  from: "Depuis",
  to: "Jusqu'à",
};

const ts = (t: string | null | undefined) => (t ? t.replace("T", " ").replace(/(\.\d+)?Z$/, "") : "—");
const n = (v: number | undefined | null) => (v ?? 0).toLocaleString("fr-FR");

function statusClass(s: number | null): string {
  if (s === null) return "";
  if (s >= 500) return "http-5xx";
  if (s >= 400) return "http-4xx";
  if (s >= 300) return "muted";
  return "";
}

// Histogram of the requests over time. One series (requests); errors and
// flagged requests are told in the tooltip and by a tick under the bar.
function Histogram({ buckets, unit, onPick }: { buckets: Bucket[]; unit: "hour" | "day"; onPick: (b: Bucket) => void }) {
  const [hover, setHover] = useState<number | null>(null);
  if (buckets.length === 0) return null;
  const W = 1000;
  const H = 120;
  const max = Math.max(...buckets.map((b) => b.count), 1);
  // Buckets are placed on a continuous time axis so that gaps show.
  const step = unit === "hour" ? 3600e3 : 86400e3;
  const t0 = Date.parse(buckets[0].t);
  const t1 = Date.parse(buckets[buckets.length - 1].t) + step;
  const slots = Math.max(1, Math.round((t1 - t0) / step));
  const slotW = W / slots;
  const barW = Math.max(1, slotW - 2);
  const x = (b: Bucket) => ((Date.parse(b.t) - t0) / step) * slotW;
  const h = hover === null ? null : buckets[hover];
  return (
    <div className="http-hist">
      <div className="row small muted" style={{ justifyContent: "space-between" }}>
        <span>
          Requêtes par {unit === "hour" ? "heure" : "jour"} (UTC) — pic {n(max)}
        </span>
        <span>Cliquez sur une barre pour filtrer cette période</span>
      </div>
      <svg viewBox={`0 0 ${W} ${H + 8}`} preserveAspectRatio="none" role="img" aria-label="Histogramme des requêtes" onMouseLeave={() => setHover(null)}>
        <line x1={0} x2={W} y1={H} y2={H} className="http-hist-axis" />
        {buckets.map((b, i) => {
          const bh = Math.max(1, (b.count / max) * (H - 4));
          return (
            <g key={b.t} onMouseEnter={() => setHover(i)} onClick={() => onPick(b)} style={{ cursor: "pointer" }}>
              <rect x={x(b)} y={0} width={Math.max(slotW, 4)} height={H + 8} fill="transparent" />
              <rect x={x(b) + 1} y={H - bh} width={barW} height={bh} rx={Math.min(2, barW / 2)} className={hover === i ? "http-hist-bar on" : "http-hist-bar"} />
              {b.flagged > 0 && <rect x={x(b) + 1} y={H + 3} width={barW} height={4} className="http-hist-flag" />}
            </g>
          );
        })}
      </svg>
      <div className="row small muted" style={{ justifyContent: "space-between" }}>
        <span className="mono">{ts(buckets[0].t)}</span>
        {h ? (
          <span>
            <b className="mono">{ts(h.t)}</b> : {n(h.count)} requêtes, {n(h.errors)} erreurs
            {h.flagged > 0 && <span className="http-flag-text">, {n(h.flagged)} signalées par les règles</span>}
          </span>
        ) : (
          <span>
            <span className="http-flag-swatch" /> période avec des requêtes signalées
          </span>
        )}
        <span className="mono">{ts(new Date(t1 - step).toISOString())}</span>
      </div>
    </div>
  );
}

function Detail({ r, onFilter, onClose }: { r: Req; onFilter: (k: keyof Filters, v: string) => void; onClose: () => void }) {
  const pivot = (k: keyof Filters, v: string | undefined, label: string) =>
    v ? (
      <button className="ghost small" onClick={() => onFilter(k, v)}>
        {label}
      </button>
    ) : null;
  const rows: [string, React.ReactNode][] = [
    ["Horodatage", r.ts ? `${fmtDate(r.ts)}${r.tz_known ? "" : " (heure locale du serveur, fuseau inconnu)"}` : "—"],
    ["Client", r.client_ip],
    ["Utilisateur", r.username],
    ["Requête", `${r.method} ${r.uri_stem}${r.uri_query ? "?" + r.uri_query : ""}`],
    ["Code", r.status ?? "—"],
    ["Octets envoyés / reçus", `${r.bytes_out ?? "—"} / ${r.bytes_in ?? "—"}`],
    ["Durée (ms)", r.time_taken ?? undefined],
    ["User-Agent", r.user_agent],
    ["Referer", r.referer],
    ["Serveur", [r.server, r.site, r.vhost, r.server_ip].filter(Boolean).join(" · ")],
    ["Journal", `${r.file}:${r.line}`],
    ["Règles", r.flagged ? "signalée par au moins une règle (voir les détections)" : "aucune règle"],
  ];
  return (
    <Drawer title={<h2 style={{ overflowWrap: "anywhere" }}>{`${r.method} ${r.uri_stem}`}</h2>} onClose={onClose}>
      <div className="stack">
        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
          {pivot("ip", r.client_ip, "Toutes les requêtes de cette IP")}
          {pivot("uri", r.uri_stem, "Toutes les requêtes vers cette URL")}
          {pivot("ua", r.user_agent, "Même User-Agent")}
        </div>
        <dl className="facts">
          {rows
            .filter(([, v]) => v !== undefined && v !== "")
            .map(([k, v]) => (
              <div key={k} style={{ display: "contents" }}>
                <dt>{k}</dt>
                <dd className="mono small" style={{ overflowWrap: "anywhere" }}>
                  {v}
                </dd>
              </div>
            ))}
        </dl>
      </div>
    </Drawer>
  );
}

export default function HttpRequests({ c }: { c: Collection }) {
  const [f, setF] = useState<Filters>(noFilters);
  const [draft, setDraft] = useState({ q: "", ip: "" });
  const [ipSort, setIpSort] = useState("count");
  const [uriSort, setUriSort] = useState("count");
  const [order, setOrder] = useState<"asc" | "desc">("asc");
  const [open, setOpen] = useState<Req | null>(null);
  const query = { ...f, flagged: f.flagged ? "1" : "" };
  const key = JSON.stringify(f);
  const pager = usePager("http", 200, [c.id, key, order]);
  const { offset, limit } = pager;
  const stats = useLoad(() => api.get<Stats>(`/collections/${c.id}/http/stats`, { ...query, ip_sort: ipSort, uri_sort: uriSort }), [c.id, key, ipSort, uriSort]);
  const list = useLoad(
    () =>
      api.get<{ run_id: number; total: number; total_capped: boolean; items: Req[]; stats: Record<string, unknown> | null }>(
        `/collections/${c.id}/http/requests`,
        { ...query, order, limit, offset },
      ),
    [c.id, key, order, offset, limit],
  );
  const set = (k: keyof Filters, v: string | boolean) => {
    setF((o) => ({ ...o, [k]: v }));
    if (k === "ip" || k === "q") setDraft((d) => ({ ...d, [k]: String(v) }));
    setOpen(null);
  };
  const active = (Object.keys(f) as (keyof Filters)[]).filter((k) => f[k]);

  if (stats.data && stats.data.run_id === 0)
    return (
      <section className="panel">
        <Empty title="Pas de requêtes HTTP">
          Cette vue liste toutes les requêtes des journaux d'accès IIS, Apache et nginx de la collecte. Elle est remplie par l'analyse des
          journaux web : relancez-la (« Journaux web » dans le résumé) si la collecte a été analysée avant l'ajout de cette vue.
        </Empty>
      </section>
    );
  const s = stats.data;
  const capped = list.data?.stats?.requests_capped === true;
  return (
    <section className="panel stack">
      <form
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          setF((o) => ({ ...o, q: draft.q.trim(), ip: draft.ip.trim() }));
        }}
      >
        <input className="grow" placeholder="URL ou paramètres contiennent…" value={draft.q} onChange={(e) => setDraft({ ...draft, q: e.target.value })} />
        <input placeholder="IP cliente" value={draft.ip} onChange={(e) => setDraft({ ...draft, ip: e.target.value })} style={{ width: 150 }} />
        <select value={f.status} onChange={(e) => set("status", e.target.value)}>
          <option value="">Tous les codes</option>
          {["2xx", "3xx", "4xx", "5xx"].map((x) => (
            <option key={x} value={x}>
              {x}
            </option>
          ))}
          {s?.statuses
            ?.filter((x) => x.key)
            .map((x) => (
              <option key={x.key} value={x.key}>
                {x.key} ({n(x.count)})
              </option>
            ))}
        </select>
        <select value={f.method} onChange={(e) => set("method", e.target.value)}>
          <option value="">Toutes les méthodes</option>
          {s?.methods
            ?.filter((x) => x.key)
            .map((x) => (
              <option key={x.key} value={x.key}>
                {x.key} ({n(x.count)})
              </option>
            ))}
        </select>
        {(s?.sites?.filter((x) => x.key).length ?? 0) > 1 && (
          <select value={f.site} onChange={(e) => set("site", e.target.value)}>
            <option value="">Tous les sites</option>
            {s?.sites
              ?.filter((x) => x.key)
              .map((x) => (
                <option key={x.key} value={x.key}>
                  {x.key} ({n(x.count)})
                </option>
              ))}
          </select>
        )}
        <label className="check small">
          <input type="checkbox" checked={f.flagged} onChange={(e) => set("flagged", e.target.checked)} />
          Signalées par les règles
        </label>
        <button>Filtrer</button>
      </form>
      {active.length > 0 && (
        <div className="row small" style={{ gap: 6, flexWrap: "wrap" }}>
          {active.map((k) => (
            <button key={k} className="chip" onClick={() => set(k, k === "flagged" ? false : "")} title="Retirer ce filtre">
              {filterLabels[k]}
              {k !== "flagged" && <> : <span className="mono">{String(f[k]).replace("T", " ").replace(/:00Z$/, "")}</span></>} ×
            </button>
          ))}
          <button className="ghost small" onClick={() => (setF(noFilters), setDraft({ q: "", ip: "" }))}>
            Tout effacer
          </button>
        </div>
      )}
      <ErrorNote error={stats.error ?? list.error} />
      {capped && (
        <div className="notice warn">Plus de 5 millions de requêtes : les suivantes ont été analysées par les règles mais ne sont pas dans cette vue.</div>
      )}
      {s && (
        <>
          <div className="row small" style={{ gap: 18, flexWrap: "wrap" }}>
            <span>
              <b>{n(s.total)}</b> requêtes
            </span>
            <span>
              <b>{n(s.ip_count)}</b> adresses IP
            </span>
            <span className="muted">
              du <span className="mono">{ts(s.first)}</span> au <span className="mono">{ts(s.last)}</span> UTC
            </span>
          </div>
          {s.histogram && s.unit && (
            <Histogram
              buckets={s.histogram}
              unit={s.unit}
              onPick={(b) => {
                const end = new Date(Date.parse(b.t) + (s.unit === "hour" ? 3600e3 : 86400e3) - 1000).toISOString();
                setF((o) => ({ ...o, from: b.t.replace(/\.\d+Z$/, "Z"), to: end.replace(/\.\d+Z$/, "Z") }));
              }}
            />
          )}
          <div className="http-grid">
            <div className="stack">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <h3>Adresses IP ({n(s.ip_count)})</h3>
                <select className="small" value={ipSort} onChange={(e) => setIpSort(e.target.value)} aria-label="Tri des adresses IP">
                  <option value="count">Plus de requêtes</option>
                  <option value="errors">Plus d'erreurs</option>
                  <option value="writes">Plus d'écritures (POST, PUT…)</option>
                  <option value="flagged">Plus de requêtes signalées</option>
                  <option value="uris">Plus d'URL distinctes (balayage)</option>
                  <option value="first">Premières vues</option>
                  <option value="rare">Moins de requêtes</option>
                </select>
              </div>
              <div className={`table-wrap http-top${stats.loading ? " is-loading" : ""}`}>
                <table>
                  <thead>
                    <tr>
                      <th>IP</th>
                      <th className="num">Req.</th>
                      <th className="num" title="Codes 4xx et 5xx">
                        Err.
                      </th>
                      <th className="num" title="Méthodes autres que GET, HEAD, OPTIONS">
                        Écr.
                      </th>
                      <th className="num" title="Requêtes signalées par les règles">
                        Sig.
                      </th>
                      <th className="num" title="URL distinctes">
                        URL
                      </th>
                      <th>Première / dernière</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.ips?.map((x) => (
                      <tr key={x.ip} className={`clickable${f.ip === x.ip ? " selected" : ""}`} onClick={() => set("ip", f.ip === x.ip ? "" : x.ip)}>
                        <td className="mono small">{x.ip || "—"}</td>
                        <td className="num small">{n(x.count)}</td>
                        <td className="num small">{x.errors ? n(x.errors) : ""}</td>
                        <td className="num small">{x.writes ? n(x.writes) : ""}</td>
                        <td className="num small">{x.flagged ? <b className="http-flag-text">{n(x.flagged)}</b> : ""}</td>
                        <td className="num small">{n(x.uris)}</td>
                        <td className="nowrap small mono muted">
                          {ts(x.first).slice(5, 16)} → {ts(x.last).slice(5, 16)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="stack">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <h3>URL</h3>
                <select className="small" value={uriSort} onChange={(e) => setUriSort(e.target.value)} aria-label="Tri des URL">
                  <option value="count">Plus demandées</option>
                  <option value="rare">Plus rares (web shells)</option>
                  <option value="writes">Plus d'écritures</option>
                  <option value="errors">Plus d'erreurs</option>
                  <option value="flagged">Plus de requêtes signalées</option>
                  <option value="first">Premières vues</option>
                </select>
              </div>
              <div className={`table-wrap http-top${stats.loading ? " is-loading" : ""}`}>
                <table>
                  <thead>
                    <tr>
                      <th>URL</th>
                      <th className="num">Req.</th>
                      <th className="num">IP</th>
                      <th className="num">Err.</th>
                      <th className="num">Écr.</th>
                      <th className="num">Sig.</th>
                    </tr>
                  </thead>
                  <tbody>
                    {s.uris?.map((x) => (
                      <tr key={x.uri} className={`clickable${f.uri === x.uri ? " selected" : ""}`} onClick={() => set("uri", f.uri === x.uri ? "" : x.uri)}>
                        <td className="mono small" style={{ overflowWrap: "anywhere" }}>
                          {x.uri || "—"}
                        </td>
                        <td className="num small">{n(x.count)}</td>
                        <td className="num small">{n(x.ips)}</td>
                        <td className="num small">{x.errors ? n(x.errors) : ""}</td>
                        <td className="num small">{x.writes ? n(x.writes) : ""}</td>
                        <td className="num small">{x.flagged ? <b className="http-flag-text">{n(x.flagged)}</b> : ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
          {(s.agents?.length ?? 0) > 0 && (
            <details>
              <summary>User-Agents ({s.agents!.length} les plus fréquents)</summary>
              <div className="table-wrap http-top">
                <table>
                  <tbody>
                    {s.agents!.map((x) => (
                      <tr key={x.key} className={`clickable${f.ua === x.key ? " selected" : ""}`} onClick={() => x.key && set("ua", f.ua === x.key ? "" : x.key)}>
                        <td className="mono small" style={{ overflowWrap: "anywhere" }}>
                          {x.key || "(vide)"}
                        </td>
                        <td className="num small">{n(x.count)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          )}
        </>
      )}
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h3>Requêtes</h3>
        <button className="small" onClick={() => setOrder(order === "asc" ? "desc" : "asc")}>
          {order === "asc" ? "Plus anciennes d'abord" : "Plus récentes d'abord"}
        </button>
      </div>
      {list.data && list.data.items.length === 0 ? (
        <Empty title="Aucune requête pour ces filtres" />
      ) : (
        <div ref={pager.anchor} className={`table-wrap${list.loading ? " is-loading" : ""}`}>
          <table>
            <thead>
              <tr>
                <th>Horodatage (UTC)</th>
                <th>Client</th>
                <th>Requête</th>
                <th className="num">Code</th>
                <th className="num">Taille</th>
                <th>User-Agent</th>
              </tr>
            </thead>
            <tbody>
              {list.data?.items.map((r) => (
                <tr key={r.id} className={`clickable${open?.id === r.id ? " selected" : ""}`} onClick={() => setOpen(r)}>
                  <td className="nowrap small mono">
                    {ts(r.ts)}
                    {!r.tz_known && <span title="Heure locale du serveur, fuseau inconnu"> *</span>}
                  </td>
                  <td className="small mono">{r.client_ip}</td>
                  <td className="small mono" style={{ overflowWrap: "anywhere" }}>
                    {r.flagged && (
                      <span className="http-flag-dot" title="Signalée par une règle" aria-label="Signalée par une règle">
                        ●{" "}
                      </span>
                    )}
                    <b>{r.method}</b> {r.uri_stem}
                    {r.uri_query && <span className="muted">?{r.uri_query.length > 160 ? r.uri_query.slice(0, 160) + "…" : r.uri_query}</span>}
                  </td>
                  <td className={`num small ${statusClass(r.status)}`}>{r.status ?? "—"}</td>
                  <td className="num small nowrap">{r.bytes_out !== null ? fmtSize(r.bytes_out) : ""}</td>
                  <td className="small muted" style={{ maxWidth: 260, overflowWrap: "anywhere" }}>
                    {r.user_agent && r.user_agent.length > 90 ? r.user_agent.slice(0, 90) + "…" : r.user_agent}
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
      {open && <Detail r={open} onFilter={(k, v) => set(k, v)} onClose={() => setOpen(null)} />}
    </section>
  );
}
