import { useEffect, useState } from "react";
import { api } from "../api";
import { ErrorNote, fmtDate, useLoad } from "../components/ui";

type Artifact = { artifact: string; count: number; hosts: number };
type StackField = { field: string; path: string[]; fill_rate: number; distinct: number; example: string; suggested: boolean };
type StackItem = { value: string; example: string; count: number; machines: string[]; first: string | null; last: string | null };
type StackResult = {
  machines: number;
  machines_with_artifact: number;
  max_hosts: number;
  rare_values: number;
  items: StackItem[];
};

/**
 * Stacking (ADR 0015): the values of one field of one artifact grouped
 * across the machines of the case, rarest first.
 */
export function CaseStack({ caseId, onPivot }: { caseId: number; onPivot: (q: string) => void }) {
  const arts = useLoad(() => api.get<Artifact[]>(`/cases/${caseId}/artifacts`), [caseId]);
  const [artifact, setArtifact] = useState("");
  const [field, setField] = useState("");
  const [maxHosts, setMaxHosts] = useState(1);
  const [normalize, setNormalize] = useState(true);
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");

  const fields = useLoad(
    () =>
      artifact
        ? api.get<{ fields: StackField[] }>(`/cases/${caseId}/stack/fields`, { artifact })
        : Promise.resolve({ fields: [] as StackField[] }),
    [caseId, artifact],
  );
  // Preselect the suggested field of the artifact.
  useEffect(() => {
    const fs = fields.data?.fields ?? [];
    setField(fs.length ? fs[0].field : "");
  }, [fields.data]);
  const path = (fields.data?.fields ?? []).find((f) => f.field === field)?.path ?? [];

  const res = useLoad(
    () =>
      artifact && path.length
        ? api.get<StackResult>(`/cases/${caseId}/stack`, {
            artifact,
            field: path,
            max_hosts: maxHosts,
            normalize: normalize ? "1" : "",
            q: query,
          })
        : Promise.resolve(null),
    [caseId, artifact, path.join("\u0000"), maxHosts, normalize, query],
  );

  const multi = (arts.data ?? []).filter((a) => a.hosts > 0);
  const r = res.data;
  return (
    <section className="panel">
      <form
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          setQuery(q.trim());
        }}
      >
        <select value={artifact} onChange={(e) => setArtifact(e.target.value)} aria-label="Artefact">
          <option value="">Artefact…</option>
          {multi.map((a) => (
            <option key={a.artifact} value={a.artifact}>
              {a.artifact} ({a.hosts} machine{a.hosts > 1 ? "s" : ""})
            </option>
          ))}
        </select>
        <select value={field} onChange={(e) => setField(e.target.value)} aria-label="Champ" disabled={!artifact}>
          {(fields.data?.fields ?? []).map((f) => (
            <option key={f.field} value={f.field} title={f.example}>
              {f.field}
              {f.suggested ? " (suggéré)" : ""}
            </option>
          ))}
        </select>
        <label className="row small">
          présent sur ≤
          <input
            type="number"
            min={1}
            max={Math.max(1, r?.machines ?? 50)}
            value={maxHosts}
            style={{ width: 64 }}
            onChange={(e) => setMaxHosts(Math.max(1, Number(e.target.value) || 1))}
            aria-label="Nombre maximal de machines"
          />
          machine{maxHosts > 1 ? "s" : ""}
        </label>
        <label className="row small" title="Regroupe C:\Users\alice\… et C:\Users\bob\…, les GUID et identifiants hexadécimaux">
          <input type="checkbox" checked={normalize} onChange={(e) => setNormalize(e.target.checked)} />
          normaliser
        </label>
        <input className="grow mono" placeholder="Filtrer les valeurs…" value={q} onChange={(e) => setQ(e.target.value)} />
        <button>Filtrer</button>
      </form>
      <div className="panel-body stack">
        <p className="muted small">
          Regroupe les valeurs d'un champ sur toutes les machines du dossier et montre les plus rares : un service, une tâche ou un exécutable présent sur une
          seule machine parmi d'autres semblables mérite un regard.
        </p>
        <ErrorNote error={arts.error ?? fields.error ?? res.error} />
        {!artifact && multi.length === 0 && !arts.loading && <p className="muted">Aucun événement dans ce dossier pour l'instant.</p>}
        {r && (
          <>
            <p>
              <b>{r.rare_values.toLocaleString("fr-FR")}</b> valeur{r.rare_values > 1 ? "s" : ""} présente{r.rare_values > 1 ? "s" : ""} sur{" "}
              {r.max_hosts} machine{r.max_hosts > 1 ? "s" : ""} au plus, parmi {r.machines_with_artifact} machine
              {r.machines_with_artifact > 1 ? "s" : ""} ayant cet artefact ({r.machines} dans le dossier).
              {r.items.length < r.rare_values && <span className="muted"> {r.items.length} premières affichées.</span>}
            </p>
            {r.machines_with_artifact < 3 && (
              <div className="notice warn">Comparaison peu significative : il faut plusieurs machines comparables pour qu'une valeur rare ressorte.</div>
            )}
            {r.items.length > 0 && (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Valeur</th>
                      <th>Machines</th>
                      <th className="num">Nb</th>
                      <th>Première</th>
                      <th>Dernière</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {r.items.map((it) => (
                      <tr key={it.value}>
                        <td className="mono small" title={it.example !== it.value ? `Exemple : ${it.example}` : undefined} style={{ overflowWrap: "anywhere" }}>
                          {it.example}
                        </td>
                        <td>{it.machines.join(", ")}</td>
                        <td className="num">{it.count.toLocaleString("fr-FR")}</td>
                        <td className="nowrap mono small">{fmtDate(it.first)}</td>
                        <td className="nowrap mono small">{fmtDate(it.last)}</td>
                        <td>
                          <button className="small" onClick={() => onPivot(it.example)} title="Chercher cette valeur sur toutes les machines">
                            Pivoter
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
        {res.loading && artifact && path.length > 0 && <p className="muted">Calcul en cours…</p>}
      </div>
    </section>
  );
}
