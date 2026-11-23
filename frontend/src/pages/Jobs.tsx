import { Link } from "react-router-dom";
import { api } from "../api";
import { ErrorNote, Status, fmtDate, useLoad } from "../components/ui";
import { Job } from "../types";

const kindLabel: Record<string, string> = {
  "collector.build": "Génération de collecteur",
  "collection.ingest": "Extraction de collecte",
  "analysis.run": "Analyse",
  "sources.update": "Mise à jour des sources",
  "sources.check": "Vérification des versions",
  "yara.compile": "Compilation YARA",
  "velociraptor.catalog": "Catalogue Velociraptor",
};

function target(j: Job) {
  const p = j.payload ?? {};
  if (p.collector_id) return <Link to={`/collectors/${p.collector_id}`}>collecteur #{p.collector_id}</Link>;
  if (p.collection_id) return <Link to={`/collections/${p.collection_id}`}>collecte #{p.collection_id}</Link>;
  if (p.run_id) return <span>exécution #{p.run_id}</span>;
  if (p.source_id) return <Link to="/sources">{p.source_id}</Link>;
  if (j.kind === "sources.update") return <span>{p.auto ? "automatique" : "toutes les sources"}</span>;
  return null;
}

function duration(j: Job) {
  if (!j.started_at) return "";
  const end = j.finished_at ? new Date(j.finished_at).getTime() : Date.now();
  const s = Math.round((end - new Date(j.started_at).getTime()) / 1000);
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}

export default function JobsPage() {
  const { data, error } = useLoad(() => api.get<Job[]>("/jobs", { limit: 200 }), [], { pollMs: 3000 });
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Tâches</h1>
          <p>Traitements en arrière-plan : générations, extractions, analyses et mises à jour.</p>
        </div>
      </div>
      <ErrorNote error={error} />
      <section className="panel table-wrap">
        <table>
          <thead>
            <tr>
              <th>Tâche</th>
              <th>Objet</th>
              <th>État</th>
              <th>Créée</th>
              <th>Durée</th>
              <th>Erreur</th>
            </tr>
          </thead>
          <tbody>
            {data?.map((j) => (
              <tr key={j.id}>
                <td>{kindLabel[j.kind] ?? j.kind}</td>
                <td className="small">{target(j)}</td>
                <td>
                  <Status s={j.status} />
                </td>
                <td className="small nowrap">{fmtDate(j.created_at)}</td>
                <td className="small nowrap">{duration(j)}</td>
                <td className="small" style={{ maxWidth: 420, color: "var(--err)", overflowWrap: "anywhere" }}>
                  {j.error.split("\n")[0]}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
