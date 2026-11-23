import { Link } from "react-router-dom";
import { api } from "../api";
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

export default function Dashboard() {
  const { data, error } = useLoad(() => api.get<Dash>("/dashboard"), [], { pollMs: 15000 });
  if (!data) return <ErrorNote error={error} />;
  const s = data.sources;
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Tableau de bord</h1>
          <p>Vue d'ensemble des collectes analysées et de l'état des outils et règles de détection.</p>
        </div>
        <div className="spacer row">
          <Link className="btn" to="/collections">
            Importer une collecte
          </Link>
          <Link className="btn primary" to="/collectors/new">
            Créer un collecteur
          </Link>
        </div>
      </div>

      <div className="stats-row">
        <Link to="/cases" className="panel stat">
          <b>{data.open_cases}</b>
          <span className="muted">dossiers ouverts</span>
        </Link>
        <Link to="/collections" className="panel stat">
          <b>{data.collections}</b>
          <span className="muted">collectes</span>
        </Link>
        <Link to="/collectors" className="panel stat">
          <b>{data.collectors}</b>
          <span className="muted">collecteurs générés</span>
        </Link>
        <Link to="/jobs" className="panel stat">
          <b>{data.active_jobs}</b>
          <span className="muted">tâches en cours</span>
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
              <div className="notice warn">
                {s.not_installed} source(s) pas encore installée(s) — l'installation se fait en arrière-plan.
              </div>
            )}
            {s.errors > 0 && <div className="notice err">{s.errors} source(s) en erreur lors de la dernière mise à jour.</div>}
            {s.updates_available > 0 ? (
              <div className="notice warn">{s.updates_available} mise(s) à jour disponible(s).</div>
            ) : (
              <div className="notice ok">Toutes les sources actives sont à jour.</div>
            )}
            <span className="muted small">
              {s.total} sources · dernière mise à jour automatique {fmtAgo(data.last_auto_update)}
            </span>
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h2>Détections critiques et élevées</h2>
        </div>
        {data.top_findings.length === 0 ? (
          <Empty title="Aucune détection critique ou élevée">Importez une collecte pour lancer les analyses.</Empty>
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
  );
}
