import { Link } from "react-router-dom";
import { api } from "../api";
import { Pane, PaneHead } from "../components/Shell";
import { Empty, ErrorNote, SevBadge, SevBar, fmtAgo, useLoad, engineLabel } from "../components/ui";
import { Severity } from "../types";

interface Dash {
  open_cases: number;
  collections: number;
  collectors: number;
  active_jobs: number;
  severities: Partial<Record<Severity, number>>;
  top_findings: {
    collection_id: number;
    collection: string;
    hostname: string;
    rule: string;
    engine: string;
    severity: Severity;
    count: number;
  }[];
  sources: { total: number; updates_available: number; errors: number; not_installed: number };
  last_auto_update: string | null;
}

const plural = (n: number, one: string, many: string) => `${n.toLocaleString("fr-FR")} ${n > 1 ? many : one}`;

export default function Dashboard() {
  const { data, error } = useLoad(() => api.get<Dash>("/dashboard"), [], { pollMs: 15000 });
  const head = (
    <PaneHead title="Tableau de bord">
      <Link className="btn spacer" to="/collections">
        Importer une collecte
      </Link>
      <Link className="btn primary" to="/collectors/new">
        Créer un collecteur
      </Link>
    </PaneHead>
  );
  if (!data)
    return (
      <Pane head={head}>
        <ErrorNote error={error} />
      </Pane>
    );
  const s = data.sources;
  return (
    <Pane head={head}>
      <div className="stack">
        <div className="stats-row">
          <Link to="/cases" className="stat">
            <span>Dossiers ouverts</span>
            <b>{data.open_cases}</b>
          </Link>
          <Link to="/collections" className="stat">
            <span>Collectes</span>
            <b>{data.collections}</b>
          </Link>
          <Link to="/collectors" className="stat">
            <span>Collecteurs</span>
            <b>{data.collectors}</b>
          </Link>
          <Link to="/jobs" className="stat">
            <span>Tâches en cours</span>
            <b>{data.active_jobs}</b>
          </Link>
        </div>

        <div className="grid-2">
          <section className="panel">
            <div className="panel-head">
              <h2>Détections</h2>
            </div>
            <div className="panel-body stack">
              <SevBar counts={data.severities} />
              <div className="row">
                {(["critical", "high", "medium", "low", "informational"] as Severity[]).map((k) => (
                  <span key={k} className="row" style={{ gap: 6 }}>
                    <SevBadge s={k} />
                    <b>{(data.severities[k] ?? 0).toLocaleString("fr-FR")}</b>
                  </span>
                ))}
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="panel-head">
              <h2>Outils et règles</h2>
              <Link className="spacer small" to="/sources">
                Gérer les sources
              </Link>
            </div>
            <div className="panel-body stack-s">
              {s.not_installed > 0 && (
                <div className="status-line warn">
                  {plural(s.not_installed, "source en cours d'installation", "sources en cours d'installation")}
                </div>
              )}
              {s.errors > 0 && (
                <div className="status-line err">
                  {plural(s.errors, "source en échec à la dernière mise à jour", "sources en échec à la dernière mise à jour")}
                </div>
              )}
              {s.updates_available > 0 ? (
                <div className="status-line warn">
                  <Link to="/sources">{plural(s.updates_available, "mise à jour disponible", "mises à jour disponibles")}</Link>
                </div>
              ) : (
                <div className="status-line ok">Sources à jour</div>
              )}
              <span className="muted small">
                {s.total} sources, vérifiées automatiquement {fmtAgo(data.last_auto_update)}
              </span>
            </div>
          </section>
        </div>

        <section className="panel">
          <div className="panel-head">
            <h2>Détections critiques et élevées</h2>
          </div>
          {data.top_findings.length === 0 ? (
            <Empty title="Rien de critique ni d'élevé">Les détections apparaissent ici après l'import d'une collecte.</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Sévérité</th>
                    <th>Règle</th>
                    <th>Moteur</th>
                    <th>Machine</th>
                    <th className="num">Occurrences</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top_findings.map((f, i) => (
                    <tr key={i}>
                      <td>
                        <SevBadge s={f.severity} />
                      </td>
                      <td>
                        <Link to={`/collections/${f.collection_id}?tab=findings&rule=${encodeURIComponent(f.rule)}`}>{f.rule}</Link>
                      </td>
                      <td>{engineLabel[f.engine] ?? f.engine}</td>
                      <td>{f.hostname || f.collection}</td>
                      <td className="num">{f.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </Pane>
  );
}
