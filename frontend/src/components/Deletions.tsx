import { useState } from "react";
import { api } from "../api";
import { useCan } from "../workspace";
import { Case, Deletion } from "../types";
import { ErrorNote, Modal, Status, fmtDate, useAction, useConfirm, useLoad } from "./ui";

/** Deletion of a case with everything it contains, confirmed by typing its name. */
export function DeleteCaseDialog({ c, onClose, onDone }: { c: Case; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState("");
  const act = useAction();
  const ok = name.trim() === c.name.trim();
  const submit = () => ok && !act.busy && act.run(() => api.del<Deletion>(`/cases/${c.id}`, { name })).then((d) => d && onDone());
  return (
    <Modal
      title="Supprimer le dossier"
      onClose={onClose}
      footer={
        <button className="danger" disabled={!ok || act.busy} onClick={submit}>
          Supprimer définitivement
        </button>
      }
    >
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <p>
          Tout le contenu du dossier sera effacé, sans corbeille : {c.collections} collecte{c.collections > 1 ? "s" : ""} avec leurs fichiers et
          leurs résultats, {c.collectors} collecteur{c.collectors > 1 ? "s" : ""}, le tri et les IOC du dossier. Les analyses en cours sont
          arrêtées.
        </p>
        <p className="muted small">
          Les rapports et fichiers déjà téléchargés ne sont pas concernés, ni les IOC et règles communs à toute la plateforme.
        </p>
        <label className="field">
          <span>
            Saisissez <b>{c.name}</b> pour confirmer
          </span>
          <input value={name} onChange={(e) => setName(e.target.value)} autoFocus autoComplete="off" spellCheck={false} />
        </label>
        <ErrorNote error={act.error} />
      </form>
    </Modal>
  );
}

const kindLabel = { case: "Dossier", collection: "Collecte", collector: "Collecteur" };
const active = (d: Deletion) => d.status === "queued" || d.status === "running";

/** Progress and certificates of the deletions, hidden when there are none. */
export function DeletionsPanel() {
  const confirm = useConfirm();
  const can = useCan();
  const act = useAction();
  const { data, error, reload } = useLoad(
    () => api.get<{ items: Deletion[]; orphans: string[] }>("/deletions", { limit: 20 }),
    [],
    { pollMs: 2000, pollWhile: (d) => d.items.some(active) },
  );
  if (error) return <ErrorNote error={error} />;
  if (!data || (data.items.length === 0 && data.orphans.length === 0)) return null;
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Suppressions</h2>
      </div>
      <ErrorNote error={act.error} />
      {data.orphans.length > 0 && (
        <div className="notice warn row">
          <span className="grow">
            {data.orphans.length > 1
              ? `${data.orphans.length} répertoires ou bases ne correspondent plus à aucun dossier, laissés par une ancienne suppression.`
              : "Un répertoire ou une base ne correspond plus à aucun dossier, laissé par une ancienne suppression."}
          </span>
          {can("cases.purge") && (
            <button
              className="danger small"
              disabled={act.busy}
              onClick={() =>
                confirm({
                  title: "Effacer définitivement ces répertoires et bases ?",
                  text: <span className="mono small">{data.orphans.slice(0, 20).join("\n")}</span>,
                  action: "Effacer définitivement",
                  danger: true,
                }, () => act.run(() => api.post("/deletions-actions/erase-orphans")).then(reload))
              }
            >
              Effacer
            </button>
          )}
        </div>
      )}
      {data.items.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Objet</th>
                <th>État</th>
                <th>Demandée</th>
                <th>Terminée</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.items.map((d) => (
                <tr key={d.id}>
                  <td>
                    {kindLabel[d.kind]} n° {d.target_id}
                  </td>
                  <td>
                    <Status s={d.status} label={d.status === "failed" ? "Incomplète" : d.status === "done" ? "Vérifiée" : undefined} />
                    {d.step && d.status === "running" && <div className="muted small">{d.step}</div>}
                    {d.error && <div className="small" style={{ color: "var(--err)", overflowWrap: "anywhere" }}>{d.error}</div>}
                  </td>
                  <td className="nowrap">
                    {fmtDate(d.requested_at)}
                    <div className="muted small">{d.requested_by}</div>
                  </td>
                  <td className="nowrap">{fmtDate(d.finished_at)}</td>
                  <td className="nowrap">
                    {d.status === "failed" && (
                      <button
                        className="small"
                        disabled={act.busy}
                        onClick={() =>
                          act.run(() => api.post(`/deletions/${d.id}/retry`)).then(reload)
                        }
                      >
                        Relancer
                      </button>
                    )}{" "}
                    {!active(d) && (
                      <a className="btn small" href={`/api/deletions/${d.id}/report`} download>
                        Procès-verbal
                      </a>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
