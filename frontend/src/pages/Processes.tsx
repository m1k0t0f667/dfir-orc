import { useEffect, useState } from "react";
import { api } from "../api";
import { Drawer, Empty, ErrorNote, Pager, fmtDate, useAction, useLoad, usePager } from "../components/ui";
import MemExtracts from "../components/MemExtracts";
import { useCan } from "../workspace";
import { Collection } from "../types";

// Process trees rebuilt from Sysmon, Security 4688 and memory (ADR 0027).

export type Proc = {
  id: number;
  node: number;
  parent_node: number | null;
  host: string;
  pid: number;
  ppid: number;
  guid?: string;
  image: string;
  name: string;
  command_line: string;
  user: string;
  logon_id?: string;
  integrity?: string;
  hashes?: string;
  cwd?: string;
  started_at: string | null;
  ended_at: string | null;
  sources: string[];
  flags: string[];
  refs?: string[];
  children: number;
};

type TreeNode = Proc & { kids: TreeNode[]; more: number };

type WebRequest = { id: number; ts: string | null; artifact: string; message: string };

type TreeResp = { ancestors: Proc[]; node: TreeNode; web_requests: WebRequest[] };

type ListResp = {
  run_id: number;
  stats: Record<string, unknown> | null;
  flag_labels: Record<string, string>;
  total: number;
  total_capped: boolean;
  items: Proc[];
  hosts: string[];
};

export const processSourceLabel: Record<string, string> = {
  sysmon: "Sysmon",
  security: "Security 4688",
  memory: "Mémoire",
  inferred: "Déduits",
};

const ts = (t: string | null) => (t ? t.replace("T", " ").replace(/(\.\d+)?Z$/, "") : "—");

function Flags({ p, labels }: { p: Proc; labels: Record<string, string> }) {
  if (!p.flags?.length) return null;
  return (
    <>
      {p.flags.map((f) => (
        <span key={f} className="ptree-flag" title={labels[f] ?? f}>
          {labels[f] ?? f}
        </span>
      ))}
    </>
  );
}

function ProcLabel({ p, labels }: { p: Proc; labels: Record<string, string> }) {
  const inferred = p.sources?.length === 1 && p.sources[0] === "inferred";
  return (
    <>
      <b className={inferred ? "muted" : ""}>{p.name || "?"}</b>
      <span className="muted small mono"> pid {p.pid}</span>
      {p.user && <span className="muted small"> · {p.user}</span>}
      <span className="muted small mono"> · {ts(p.started_at)}</span>
      {inferred && <span className="muted small"> · parent déduit (absent des journaux)</span>}
      <Flags p={p} labels={labels} />
      {p.command_line && <div className="ptree-cmd mono small">{p.command_line}</div>}
    </>
  );
}

// Branch renders a node and its loaded children; a node whose children
// were not loaded fetches them on demand.
function Branch({
  cid,
  n,
  focus,
  labels,
  onOpen,
  onFocus,
}: {
  cid: number;
  n: TreeNode;
  focus: number;
  labels: Record<string, string>;
  onOpen: (p: Proc) => void;
  onFocus: (p: Proc) => void;
}) {
  const [kids, setKids] = useState<TreeNode[]>(n.kids);
  const [more, setMore] = useState(n.more);
  const [open, setOpen] = useState(n.kids.length > 0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setKids(n.kids);
    setMore(n.more);
    setOpen(n.kids.length > 0);
  }, [n]);
  const expand = () => {
    if (open) return setOpen(false);
    if (kids.length > 0 || n.children === 0) return setOpen(true);
    setLoading(true);
    api
      .get<TreeResp>(`/collections/${cid}/processes/${n.id}/tree`, { depth: 1 })
      .then((r) => {
        setKids(r.node.kids);
        setMore(r.node.more);
        setOpen(true);
      })
      .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setLoading(false));
  };
  return (
    <li>
      <div className={`ptree-node${n.id === focus ? " focus" : ""}${n.flags?.length ? " flagged" : ""}`}>
        <button
          className="ghost small ptree-toggle"
          disabled={n.children === 0}
          aria-expanded={n.children ? open : undefined}
          aria-label={open ? "Replier" : "Déplier"}
          onClick={expand}
        >
          {n.children === 0 ? "·" : loading ? "…" : open ? "−" : "+"}
        </button>
        <div className="grow clickable" onClick={() => onOpen(n)} style={{ minWidth: 0 }}>
          <ProcLabel p={n} labels={labels} />
        </div>
        {n.children > 0 && <span className="muted small nowrap">{n.children} enfant{n.children > 1 ? "s" : ""}</span>}
        {n.id !== focus && (
          <button className="ghost small" title="Centrer l'arbre sur ce processus" onClick={() => onFocus(n)}>
            Centrer
          </button>
        )}
      </div>
      <ErrorNote error={error} />
      {open && kids.length > 0 && (
        <ul className="ptree">
          {kids.map((k) => (
            <Branch key={k.id} cid={cid} n={k} focus={focus} labels={labels} onOpen={onOpen} onFocus={onFocus} />
          ))}
          {more > 0 && <li className="muted small ptree-more">… {more} autres enfants (centrer sur un enfant pour les voir)</li>}
        </ul>
      )}
    </li>
  );
}

function Tree({
  cid,
  id,
  labels,
  onOpen,
  onFocus,
}: {
  cid: number;
  id: number;
  labels: Record<string, string>;
  onOpen: (p: Proc) => void;
  onFocus: (p: Proc) => void;
}) {
  const { data, error, loading } = useLoad(() => api.get<TreeResp>(`/collections/${cid}/processes/${id}/tree`, { depth: 3 }), [cid, id]);
  if (error) return <ErrorNote error={error} />;
  if (!data) return <div className="muted">{loading ? "Chargement…" : ""}</div>;
  // Ancestors are nested so the chain reads as one tree.
  let body = <Branch cid={cid} n={data.node} focus={id} labels={labels} onOpen={onOpen} onFocus={onFocus} />;
  for (let i = data.ancestors.length - 1; i >= 0; i--) {
    const a = data.ancestors[i];
    body = (
      <li>
        <div className="ptree-node ancestor">
          <span className="ptree-toggle muted">↳</span>
          <div className="grow clickable" onClick={() => onOpen(a)} style={{ minWidth: 0 }}>
            <ProcLabel p={a} labels={labels} />
          </div>
          {a.children > 1 && <span className="muted small nowrap">{a.children} enfants</span>}
          <button className="ghost small" onClick={() => onFocus(a)}>
            Centrer
          </button>
        </div>
        <ul className="ptree">{body}</ul>
      </li>
    );
  }
  return (
    <div className="stack">
      <ul className="ptree root">{body}</ul>
      {data.web_requests.length > 0 && (
        <div className="stack">
          <h3>Requêtes web juste avant ({data.web_requests.length})</h3>
          <p className="muted small">
            Requêtes HTTP journalisées dans les 2 minutes précédant le lancement, les plus proches d'abord. Seules les requêtes que l'analyse
            des journaux web a copiées dans la timeline apparaissent (POST, erreurs, requêtes suspectes).
          </p>
          <div className="table-wrap">
            <table>
              <tbody>
                {data.web_requests.map((w) => (
                  <tr key={w.id}>
                    <td className="nowrap small mono">{ts(w.ts)}</td>
                    <td className="small" style={{ overflowWrap: "anywhere" }}>
                      {w.message}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

function Detail({ cid, p, labels, onFocus, onClose }: { cid: number; p: Proc; labels: Record<string, string>; onFocus: () => void; onClose: () => void }) {
  const rows: [string, React.ReactNode][] = [
    ["Image", p.image],
    ["Ligne de commande", p.command_line],
    ["Machine", p.host],
    ["PID / PPID", `${p.pid} / ${p.ppid}`],
    ["GUID", p.guid],
    ["Utilisateur", p.user],
    ["Session (LogonId)", p.logon_id],
    ["Intégrité", p.integrity],
    ["Début", p.started_at ? fmtDate(p.started_at) : "inconnu"],
    ["Fin", p.ended_at ? fmtDate(p.ended_at) : "—"],
    ["Dossier courant", p.cwd],
    ["Empreintes", p.hashes],
    ["Sources", p.sources.map((s) => processSourceLabel[s] ?? s).join(", ")],
    ["Signalements", p.flags.length ? p.flags.map((f) => labels[f] ?? f).join(" ; ") : "—"],
    ["Enregistrements", p.refs?.join("\n")],
  ];
  return (
    <Drawer title={<h2 style={{ overflowWrap: "anywhere" }}>{p.name}</h2>} onClose={onClose}>
      <div className="stack">
        <button className="small" onClick={onFocus} style={{ alignSelf: "flex-start" }}>
          Centrer l'arbre sur ce processus
        </button>
        <dl className="facts">
          {rows
            .filter(([, v]) => v !== undefined && v !== "")
            .map(([k, v]) => (
              <div key={k} style={{ display: "contents" }}>
                <dt>{k}</dt>
                <dd className="mono small" style={{ overflowWrap: "anywhere", whiteSpace: "pre-wrap" }}>
                  {v}
                </dd>
              </div>
            ))}
        </dl>
        {p.sources.includes("memory") && <MemExtracts key={p.id} cid={cid} pid={p.pid} name={p.name} refs={p.refs} />}
      </div>
    </Drawer>
  );
}

export default function Processes({ c, node }: { c: Collection; node?: number }) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [host, setHost] = useState("");
  const [flag, setFlag] = useState("");
  const [focus, setFocus] = useState<number | null>(null);
  const [lost, setLost] = useState(false);
  const [launched, setLaunched] = useState(false);
  // A detection links to its process by node number in the last run.
  useEffect(() => {
    if (node === undefined) return;
    api
      .get<ListResp>(`/collections/${c.id}/processes`, { node, limit: 1 })
      .then((r) => (r.items[0] ? setFocus(r.items[0].id) : setLost(true)))
      .catch(() => setLost(true));
  }, [c.id, node]);
  const [open, setOpen] = useState<Proc | null>(null);
  const pager = usePager("processes", 100, [c.id, query, host, flag]);
  const { offset, limit } = pager;
  const list = useLoad(
    () =>
      api.get<ListResp>(`/collections/${c.id}/processes`, {
        q: query,
        host,
        flag: flag === "*" ? "" : flag,
        flagged: flag === "*" ? "1" : "",
        limit,
        offset,
      }),
    [c.id, query, host, flag, offset, limit],
    // Once the build is queued, wait for its result.
    { pollMs: launched ? 3000 : undefined, pollWhile: (d) => d.run_id === 0 },
  );
  const can = useCan();
  const act = useAction();
  const labels = list.data?.flag_labels ?? {};
  if (list.data && list.data.run_id === 0)
    return (
      <section className="panel">
        <Empty title="Pas encore d'arbre des processus">
          L'arbre est reconstruit à partir des journaux Sysmon (événements 1 et 5), Security (4688 et 4689) et de l'analyse mémoire.
          {launched ? " Construction en cours…" : c.active_runs > 0 && " Une analyse est en cours : l'arbre sera construit à sa fin si les sources le permettent."}
        </Empty>
        <ErrorNote error={act.error} />
        {can("collections.write") && c.status === "ready" && (
          <div className="row" style={{ justifyContent: "center" }}>
            <button
              disabled={act.busy || launched}
              onClick={() =>
                act.run(() => api.post(`/collections/${c.id}/analyze`, { engines: ["processes"] })).then((r) => {
                  if (r !== undefined) {
                    setLaunched(true);
                    list.reload();
                  }
                })
              }
            >
              Construire l'arbre des processus
            </button>
          </div>
        )}
      </section>
    );
  const skipped = list.data?.stats?.skipped;
  if (typeof skipped === "string" && list.data?.total === 0 && !query && !host && !flag)
    return (
      <section className="panel">
        <Empty title="Arbre des processus non construit">{skipped}</Empty>
      </section>
    );
  const pick = (p: Proc) => {
    setFocus(p.id);
    setOpen(null);
  };
  return (
    <section className="panel ptree-layout">
      <div className="ptree-list stack">
        <div className="toolbar">
          <form
            className="row grow"
            onSubmit={(e) => {
              e.preventDefault();
              setQuery(q);
            }}
          >
            <input className="grow" placeholder="Image ou ligne de commande" value={q} onChange={(e) => setQ(e.target.value)} />
            <button>Rechercher</button>
          </form>
        </div>
        <div className="toolbar">
          <select value={flag} onChange={(e) => setFlag(e.target.value)}>
            <option value="">Tous les processus</option>
            <option value="*">Signalés uniquement</option>
            {Object.entries(labels).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
          {(list.data?.hosts.length ?? 0) > 1 && (
            <select value={host} onChange={(e) => setHost(e.target.value)}>
              <option value="">Toutes les machines</option>
              {list.data?.hosts.map((h) => (
                <option key={h} value={h}>
                  {h}
                </option>
              ))}
            </select>
          )}
        </div>
        <ErrorNote error={list.error} />
        {list.data && list.data.items.length === 0 ? (
          <Empty title="Aucun processus pour ces filtres" />
        ) : (
          <div ref={pager.anchor} className={`table-wrap${list.loading ? " is-loading" : ""}`}>
            <table>
              <thead>
                <tr>
                  <th>Début (UTC)</th>
                  <th>Processus</th>
                </tr>
              </thead>
              <tbody>
                {list.data?.items.map((p) => (
                  <tr key={p.id} className={`clickable${focus === p.id ? " selected" : ""}`} onClick={() => setFocus(p.id)}>
                    <td className="nowrap small mono">{ts(p.started_at)}</td>
                    <td className="small" style={{ overflowWrap: "anywhere" }}>
                      <b>{p.name}</b> <span className="muted mono">{p.pid}</span>
                      <Flags p={p} labels={labels} />
                      {p.command_line && <div className="muted mono ptree-cmd">{p.command_line}</div>}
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
      </div>
      <div className="ptree-view">
        {lost && !focus && (
          <div className="notice warn">Ce processus n'existe plus : l'arbre a été reconstruit depuis la détection. Relancez la recherche.</div>
        )}
        {focus ? (
          <Tree cid={c.id} id={focus} labels={labels} onOpen={setOpen} onFocus={pick} />
        ) : (
          <Empty title="Choisissez un processus">
            L'arbre montre ses ancêtres jusqu'à la racine et ses descendants. Les processus signalés (lancés par un serveur web, PowerShell
            encodé…) sont un bon point de départ.
          </Empty>
        )}
      </div>
      {open && <Detail cid={c.id} p={open} labels={labels} onFocus={() => pick(open)} onClose={() => setOpen(null)} />}
    </section>
  );
}
