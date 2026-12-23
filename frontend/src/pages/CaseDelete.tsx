import { ReactNode, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { Pane, PaneHead } from "../components/Shell";
import { Icon } from "../components/icons";
import { ErrorNote, fmtDate, fmtSize, useAction, useLoad } from "../components/ui";
import { Case, Deletion } from "../types";
import { useCan, useWorkspace } from "../workspace";

/** What deleting a case erases (GET /cases/{id}/inventory). */
interface Inventory {
  collections: number;
  archive_bytes: number;
  events: number;
  findings: number;
  triaged: number;
  suppressions: number;
  iocs: number;
  collectors: number;
  members: number;
  running: number;
  database_bytes: number;
  disk_bytes: number;
  disk_files: number;
  /** The directory was too large to be measured in time: the size is a minimum. */
  disk_partial: boolean;
}

const nf = (n: number) => n.toLocaleString("fr-FR");
const s = (n: number) => (n > 1 ? "s" : "");

/** The steps of the deletion of a case, in the order the server goes through them (internal/purge). */
const STEPS = ["arrêt des traitements", "inventaire", "effacement des données", "réécriture des tables", "suppression des anciens journaux WAL", "vérification"];
const stepLabel: Record<string, string> = {
  "arrêt des traitements": "Arrêt des envois, extractions et analyses en cours",
  inventaire: "Inventaire pour le procès-verbal",
  "effacement des données": "Effacement de la base et des fichiers du dossier",
  "réécriture des tables": "Réécriture du registre des dossiers",
  "suppression des anciens journaux WAL": "Suppression des anciens journaux de PostgreSQL",
  vérification: "Contrôle : il ne reste rien du dossier",
};

function Rows({ rows }: { rows: [ReactNode, ReactNode, ReactNode?][] }) {
  return (
    <ul className="inv">
      {rows.map(([label, value, mark], i) => (
        <li key={i}>
          <span className="inv-mark">{mark}</span>
          <span>{label}</span>
          <span className="num muted">{value}</span>
        </li>
      ))}
    </ul>
  );
}

/** Before: what will be erased, then the name to type. */
function Ask({ c, onAsked }: { c: Case; onAsked: (d: Deletion) => void }) {
  const [name, setName] = useState("");
  const act = useAction();
  const inv = useLoad(() => api.get<Inventory>(`/cases/${c.id}/inventory`), [c.id]);
  const ok = name.trim() === c.name.trim();
  const submit = () => ok && !act.busy && act.run(() => api.del<Deletion>(`/cases/${c.id}`, { name })).then((d) => d && onAsked(d));
  const v = inv.data;
  const trash = <Icon n="trash" />;
  return (
    <div className="del">
      <h2>Supprimer définitivement ce dossier</h2>
      <p className="muted">Tout ce qui suit sera effacé du serveur, sans corbeille ni retour possible. Les autres dossiers ne sont pas touchés.</p>
      <ErrorNote error={inv.error} />
      {v && (
        <>
          <Rows
            rows={[
              [
                `${nf(v.collections)} collecte${s(v.collections)} : archives et fichiers extraits`,
                // The directory also holds the collectors: its size is given once, here.
                `${v.disk_partial ? "au moins " : ""}${fmtSize(v.disk_bytes)}`,
                trash,
              ],
              ["Événements de la timeline", nf(v.events), trash],
              ["Détections", v.triaged ? `${nf(v.findings)}, dont ${nf(v.triaged)} triée${s(v.triaged)}` : nf(v.findings), trash],
              ["Règles masquées dans ce dossier", nf(v.suppressions), trash],
              ["IOC propres au dossier", nf(v.iocs), trash],
              ["Collecteurs générés pour ce dossier", nf(v.collectors), trash],
              ["Base de données du dossier, journal compris", fmtSize(v.database_bytes), trash],
              ["Accès des membres", nf(v.members), trash],
            ]}
          />
          {v.running > 0 && (
            <p className="notice warn">
              {v.running > 1 ? `${nf(v.running)} traitements sont en cours ou en attente sur ce dossier : ils seront arrêtés.` : "Un traitement est en cours ou en attente sur ce dossier : il sera arrêté."}
            </p>
          )}
        </>
      )}
      <p className="muted">
        Il restera le numéro du dossier, la date, votre nom de compte et le procès-verbal de suppression : identifiants, empreintes SHA-256 des collectes, contrôles. Aucun nom de
        machine ni de fichier. Les rapports et fichiers déjà téléchargés, les sauvegardes du serveur, les IOC et les règles de la plateforme ne sont pas concernés.{" "}
        <a href={`/api/cases/${c.id}/report?format=md`}>Télécharger le rapport d'incident avant</a>
      </p>
      <form
        className="stack-s"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <label className="field">
          <span>
            Pour confirmer, saisissez le nom du dossier : <b>{c.name}</b>
          </span>
          <input value={name} onChange={(e) => setName(e.target.value)} autoFocus autoComplete="off" spellCheck={false} />
        </label>
        <ErrorNote error={act.error} />
        <div className="row">
          <button type="submit" className="danger" disabled={!ok || act.busy || !v}>
            Supprimer définitivement
          </button>
          <Link className="btn" to={`/cases/${c.id}`}>
            Annuler
          </Link>
        </div>
      </form>
    </div>
  );
}

/** After: the steps, then what the control found, or where it stopped. */
function Progress({ id }: { id: number }) {
  const can = useCan();
  const act = useAction();
  const { data: d, error, reload } = useLoad(() => api.get<Deletion>(`/deletions/${id}`), [id], {
    pollMs: 1500,
    pollWhile: (d) => d.status === "queued" || d.status === "running",
  });
  if (!d) return <div className="del">{error ? <ErrorNote error={error} /> : null}</div>;
  // A step the page does not know is shown as it comes, after the others.
  const steps = d.step && !STEPS.includes(d.step) ? [...STEPS, d.step] : STEPS;
  const at = d.status === "done" ? steps.length : d.status === "queued" ? -1 : steps.indexOf(d.step);
  const rows = steps.map((step, i): [ReactNode, ReactNode, ReactNode] => {
    const label = stepLabel[step] ?? step;
    if (i < at) return [label, "fait", <span className="inv-ok"><Icon n="check" /></span>];
    if (i === at) return [label, d.status === "failed" ? "arrêtée ici" : "en cours", d.status === "failed" ? <span className="inv-stop">!</span> : "…"];
    return [<span className="muted">{label}</span>, "en attente", null];
  });
  const meta = (
    <dl className="facts">
      <dt>Dossier</dt>
      <dd className="mono">n° {d.target_id}</dd>
      <dt>Demandée par</dt>
      <dd>{d.requested_by}</dd>
      <dt>Le</dt>
      <dd className="mono">{fmtDate(d.requested_at)}</dd>
      {d.finished_at && (
        <>
          <dt>Terminée</dt>
          <dd className="mono">{fmtDate(d.finished_at)}</dd>
        </>
      )}
    </dl>
  );
  if (d.status === "done")
    return (
      <div className="del" role="status">
        <h2>Dossier supprimé</h2>
        <p className="muted">Le contrôle après effacement n'a rien retrouvé du dossier, ni en base ni sur le disque.</p>
        {!!d.report?.checks?.length && <Rows rows={d.report.checks.map((c) => [c, "vérifié", <span className="inv-ok"><Icon n="check" /></span>])} />}
        {meta}
        <div className="row">
          {can("deletions.manage") && (
            <a className="btn primary" href={`/api/deletions/${d.id}/report`} download>
              Télécharger le procès-verbal
            </a>
          )}
          <Link className="btn" to="/cases">
            Retour aux dossiers
          </Link>
        </div>
      </div>
    );
  if (d.status === "failed")
    return (
      <div className="del" role="alert">
        <h2>Suppression incomplète</h2>
        <p className="notice err" style={{ overflowWrap: "anywhere" }}>
          {d.error || "La suppression s'est arrêtée sans donner sa cause."}
        </p>
        <Rows rows={rows} />
        <p className="muted">
          Le dossier reste verrouillé et rien ne peut y être ajouté. La suppression se relance : chaque étape se rejoue.
          {!can("deletions.manage") && " Un compte qui peut suivre les suppressions la relance depuis la page Dossiers."}
        </p>
        {meta}
        <ErrorNote error={act.error} />
        <div className="row">
          {can("deletions.manage") && (
            <button className="primary" disabled={act.busy} onClick={() => act.run(() => api.post(`/deletions/${d.id}/retry`)).then(reload)}>
              Relancer la suppression
            </button>
          )}
          <Link className="btn" to="/cases">
            Retour aux dossiers
          </Link>
        </div>
      </div>
    );
  return (
    <div className="del" role="status">
      <h2>Suppression en cours</h2>
      <p className="muted">Vous pouvez quitter cet écran, la suppression continue. Elle reste visible dans Activité.</p>
      <Rows rows={rows} />
      {meta}
      <div className="row">
        <Link className="btn" to="/cases">
          Retour aux dossiers
        </Link>
      </div>
    </div>
  );
}

/**
 * Deletion of a case, on its own page: what it erases, its name to type, then
 * its progress and what the control found (ADR 0021). The address keeps the
 * number of the deletion, so the page can be left and found again.
 */
export default function CaseDelete() {
  const { id } = useParams();
  const [params, setParams] = useSearchParams();
  const workspace = useWorkspace();
  const deletion = Number(params.get("deletion")) || 0;
  const { data, error } = useLoad(() => (deletion ? Promise.resolve(null) : api.get<Case>(`/cases/${id}`)), [id, deletion]);
  const title = deletion ? "Suppression du dossier" : "Supprimer le dossier";
  const back = deletion ? { to: "/cases", label: "Tous les dossiers" } : { to: `/cases/${id}`, label: "Retour au dossier" };
  return (
    <Pane
      head={
        <PaneHead title={title} back={back}>
          {data && <span className="muted ellipsis">{data.name}</span>}
        </PaneHead>
      }
    >
      {deletion ? (
        <Progress id={deletion} />
      ) : (
        <>
          <ErrorNote error={error} />
          {data && data.id === Number(id) && (
            <Ask
              c={data}
              onAsked={(d) => {
                workspace.reload();
                setParams({ deletion: String(d.id) }, { replace: true });
              }}
            />
          )}
        </>
      )}
    </Pane>
  );
}
