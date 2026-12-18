import { Fragment, useMemo, useState } from "react";
import { api } from "../api";
import { Empty, ErrorNote, fmtDate, useLoad } from "../components/ui";
import { Collection, CollectionReport, ReportItem, ReportStatus } from "../types";

// Collection report: what the collector was asked to collect, and whether
// it was collected, not found or failed (ADR 0029).

export const reportStatus: Record<ReportStatus, [string, string]> = {
  collected: ["Collecté", "ok"],
  partial: ["Partiel", "warn"],
  not_found: ["Introuvable", ""],
  failed: ["Échec", "err"],
  interrupted: ["Interrompu", "err"],
  skipped: ["Non applicable", ""],
  unknown: ["Inconnu", ""],
};
const ORDER: ReportStatus[] = ["failed", "interrupted", "partial", "not_found", "collected", "skipped", "unknown"];

type Filter = "all" | "problems" | "not_found" | "collected";
const filters: Record<Filter, [string, ReportStatus[]]> = {
  all: ["Tout", ORDER],
  problems: ["Échecs et partiels", ["failed", "interrupted", "partial", "unknown"]],
  not_found: ["Introuvables", ["not_found"]],
  collected: ["Collectés", ["collected"]],
};

function Badge({ s }: { s: ReportStatus }) {
  const [l, cls] = reportStatus[s] ?? [s, ""];
  return <span className={`badge ${cls}`}>{l}</span>;
}

function duration(s?: number): string {
  if (s == null) return "";
  if (s < 60) return `${Math.round(s)} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
  return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
}

const n = (v?: number) => (v == null ? "" : v.toLocaleString("fr-FR"));

const matches = (it: ReportItem, q: string) => !q || `${it.name} ${it.tool ?? ""} ${it.detail ?? ""}`.toLowerCase().includes(q);

/**
 * Keeps the items whose status is wanted and whose text matches q, and the
 * items with such children (GetThis rules), showing only those children.
 */
function keep(items: ReportItem[], wanted: Set<ReportStatus>, q: string): ReportItem[] {
  const out: ReportItem[] = [];
  for (const it of items) {
    const hit = matches(it, q);
    const children = (it.children ?? []).filter((c) => wanted.has(c.status) && (hit || matches(c, q)));
    if ((wanted.has(it.status) && hit) || children.length > 0) out.push({ ...it, children });
  }
  return out;
}

function Row({ it, depth, open, toggle }: { it: ReportItem; depth: number; open: boolean; toggle?: () => void }) {
  const kids = it.children?.length ?? 0;
  const amount = it.rows != null ? `${n(it.rows)} ligne${it.rows > 1 ? "s" : ""}` : it.files != null ? n(it.files) : "";
  return (
    <tr className={kids ? "clickable" : ""} onClick={toggle} aria-expanded={kids ? open : undefined}>
      <td className="nowrap">
        <Badge s={it.status} />
      </td>
      <td className="mono small" style={{ overflowWrap: "anywhere", paddingLeft: 12 + depth * 22 }}>
        {kids > 0 && <span className="muted">{open ? "▾ " : "▸ "}</span>}
        {it.name}
        {it.tool && it.tool !== it.name && <span className="muted"> · {it.tool}</span>}
      </td>
      <td className="small">
        {it.detail}
        {it.messages && it.messages.length > 0 && (
          <details onClick={(e) => e.stopPropagation()}>
            <summary className="small">
              {it.messages.length} message{it.messages.length > 1 ? "s" : ""}
            </summary>
            <pre className="mono small" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", margin: 0 }}>
              {it.messages.join("\n")}
            </pre>
          </details>
        )}
      </td>
      <td className="num small nowrap">{amount}</td>
      <td className="num small nowrap">{duration(it.seconds)}</td>
    </tr>
  );
}

export default function CollectionReportView({ c }: { c: Collection }) {
  const { data, error } = useLoad(() => api.get<CollectionReport>(`/collections/${c.id}/report`), [c.id]);
  const [filter, setFilter] = useState<Filter>("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Record<string, boolean>>({});

  const wanted = useMemo(() => new Set(filters[filter][1]), [filter]);
  const query = q.trim().toLowerCase();
  const groups = useMemo(
    () => (data?.groups ?? []).map((g) => ({ ...g, items: keep(g.items, wanted, query) })).filter((g) => g.items.length > 0),
    [data, wanted, query],
  );

  if (error) return <ErrorNote error={error} />;
  if (!data) return null;
  if (data.groups.length === 0)
    return (
      <section className="panel">
        {data.notes.map((x, i) => (
          <div key={i} className="notice warn">
            {x}
          </div>
        ))}
        <Empty title="Pas de bilan pour cette collecte">
          Le bilan est lu dans les journaux des collecteurs : l'Outcome et les statistiques GetThis de DFIR-ORC, uac.log pour UAC,
          collection_context.json pour Velociraptor. Aucun de ces fichiers n'a été trouvé.
        </Empty>
      </section>
    );

  // A filter count: items and children of every group whose status is in the filter.
  const count = (f: Filter) => {
    const set = new Set(filters[f][1]);
    let k = 0;
    const walk = (items: ReportItem[]) =>
      items.forEach((it) => {
        if (set.has(it.status)) k++;
        if (it.children) walk(it.children);
      });
    data.groups.forEach((g) => walk(g.items));
    return k;
  };

  return (
    <section className="panel stack">
      <div className="panel-body stack">
        {data.notes.map((x, i) => (
          <div key={i} className="notice warn">
            {x}
          </div>
        ))}
        <div className="muted small">
          {data.tool && <>{data.tool} · </>}
          {data.start && <>du {fmtDate(data.start)}</>}
          {data.end && <> au {fmtDate(data.end)}</>}
          {data.sources.length > 0 && <> · lu dans {data.sources.length > 3 ? `${data.sources.length} fichiers` : data.sources.join(", ")}</>}
        </div>
        {data.totals.map((t) => (
          <div key={t.label}>
            <div className="small muted" style={{ marginBottom: 4 }}>
              {t.label}
            </div>
            <div className="stats-row">
              {ORDER.filter((s) => t.counts[s]).map((s) => (
                <div key={s} className="stat">
                  <span>{reportStatus[s][0]}</span>
                  <b className={s === "failed" || s === "interrupted" ? "err" : undefined}>{n(t.counts[s])}</b>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
      <div className="toolbar">
        <div className="segmented" role="group" aria-label="Filtrer par statut">
          {(Object.keys(filters) as Filter[]).map((f) => (
            <button key={f} className={filter === f ? "on" : ""} aria-pressed={filter === f} onClick={() => setFilter(f)}>
              {filters[f][0]}
              {f !== "all" && <span className="muted"> {n(count(f))}</span>}
            </button>
          ))}
        </div>
        <input className="grow" type="search" placeholder="Commande, règle ou artefact contient…" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      {groups.length === 0 ? (
        <Empty title="Rien à afficher avec ce filtre" />
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Statut</th>
                <th>Commande, artefact ou règle</th>
                <th>Détail</th>
                <th className="num">Fichiers</th>
                <th className="num">Durée</th>
              </tr>
            </thead>
            <tbody>
              {groups.map((g) => (
                <Fragment key={g.name}>
                  <tr className="group-row">
                    <td className="nowrap">
                      <Badge s={g.status} />
                    </td>
                    <td colSpan={2}>
                      <b>{g.name}</b>
                    </td>
                    <td />
                    <td className="num small nowrap">{g.start && g.end ? duration((Date.parse(g.end) - Date.parse(g.start)) / 1000) : ""}</td>
                  </tr>
                  {g.items.map((it, i) => {
                    const key = `${g.name}/${i}/${it.name}`;
                    // Children show when opened, or when a filter or search picked them.
                    const shown = open[key] ?? (filter !== "all" || !!query);
                    const kids = it.children?.length ?? 0;
                    return (
                      <Fragment key={key}>
                        <Row it={it} depth={0} open={shown} toggle={kids ? () => setOpen((o) => ({ ...o, [key]: !shown })) : undefined} />
                        {shown && it.children?.map((ch, j) => <Row key={j} it={ch} depth={1} open={false} />)}
                      </Fragment>
                    );
                  })}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
