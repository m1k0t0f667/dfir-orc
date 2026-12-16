import { api } from "../api";
import { Empty, ErrorNote, fmtDate, useLoad } from "./ui";

interface Entry {
  id: number;
  username: string;
  action: string;
  target: string;
  details: Record<string, unknown> | null;
  created_at: string;
}

/** Audit log of the platform (/audit) or of a case (/cases/{id}/audit). */
export function AuditTable({ path }: { path: string }) {
  const { data, error } = useLoad(() => api.get<Entry[]>(path), [path]);
  if (error) return <ErrorNote error={error} />;
  if (data?.length === 0) return <Empty title="Aucune action enregistrée" />;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Date</th>
            <th>Utilisateur</th>
            <th>Action</th>
            <th>Cible</th>
            <th>Détails</th>
          </tr>
        </thead>
        <tbody>
          {data?.map((a) => (
            <tr key={a.id}>
              <td className="small nowrap">{fmtDate(a.created_at)}</td>
              <td>{a.username || "—"}</td>
              <td className="mono small">{a.action}</td>
              <td className="small">{a.target}</td>
              <td className="mono small" style={{ maxWidth: 420, overflowWrap: "anywhere" }}>
                {Object.keys(a.details ?? {}).length ? JSON.stringify(a.details) : ""}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
