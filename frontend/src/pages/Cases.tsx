import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { Empty, ErrorNote, Modal, fmtDate, useAction, useLoad } from "../components/ui";
import { Case } from "../types";
import { CollectionsTable } from "./Collections";
import { CollectorsTable } from "./Collectors";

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
          <p>Regroupez collecteurs et collectes par incident.</p>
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
      {creating && <CaseDialog onClose={() => setCreating(false)} onSaved={(c) => nav(`/cases/${c.id}`)} />}
    </div>
  );
}

export function CaseDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const nav = useNavigate();
  const [editing, setEditing] = useState(false);
  const { data, error, reload } = useLoad(() => api.get<Case>(`/cases/${id}`), [id]);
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
            <button
              className="danger"
              onClick={() =>
                window.confirm("Supprimer ce dossier ? Les collectes et collecteurs sont conservés, sans dossier.") &&
                act.run(() => api.del(`/cases/${id}`)).then(() => nav("/cases"))
              }
            >
              Supprimer
            </button>
          )}
        </div>
      </div>
      <ErrorNote error={act.error} />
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
