import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { Empty, ErrorNote, Modal, Seal, fmtDate, useAction, useLoad } from "../components/ui";
import { YaraRule } from "../types";

const TEMPLATE = `rule Suspicious_Example
{
    meta:
        description = "Décrivez ce que la règle détecte"
        author = ""
        score = 70
    strings:
        $a = "mimikatz" ascii wide nocase
    condition:
        $a
}
`;

interface RulesetInfo {
  ruleset: { version: string; files: number; skipped: Record<string, string> | null; inputs: Record<string, string> } | null;
  inputs: Record<string, string>;
}

function RuleDialog({ rule, onClose, onSaved }: { rule?: YaraRule; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(rule?.name ?? "");
  const [desc, setDesc] = useState(rule?.description ?? "");
  const [content, setContent] = useState(rule?.content ?? TEMPLATE);
  const [check, setCheck] = useState<{ valid: boolean; error?: string } | null>(null);
  const act = useAction();
  const save = () =>
    act
      .run(() =>
        rule
          ? api.put(`/yara-rules/${rule.id}`, { name, description: desc, content })
          : api.post("/yara-rules", { name, description: desc, content }),
      )
      .then((r) => r !== undefined && onSaved());
  return (
    <Modal
      wide
      title={rule ? `Modifier ${rule.name}` : "Nouvelle règle YARA"}
      onClose={onClose}
      footer={
        <>
          <button onClick={() => act.run(() => api.post<{ valid: boolean; error?: string }>("/yara-rules/validate", { content })).then((r) => r && setCheck(r))}>
            Vérifier la syntaxe
          </button>
          <button className="primary" disabled={act.busy || !name.trim()} onClick={save}>
            Enregistrer
          </button>
        </>
      }
    >
      <div className="stack">
        <div className="form-grid">
          <label className="field">
            Nom
            <input value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            Description
            <input value={desc} onChange={(e) => setDesc(e.target.value)} />
          </label>
        </div>
        <label className="field">
          Règle
          <textarea
            spellCheck={false}
            style={{ minHeight: 360 }}
            value={content}
            onChange={(e) => {
              setContent(e.target.value);
              setCheck(null);
            }}
          />
        </label>
        {check && (check.valid ? <div className="notice ok">Syntaxe valide.</div> : <div className="notice err"><pre>{check.error}</pre></div>)}
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

export default function YaraPage() {
  const { can } = useAuth();
  const [editing, setEditing] = useState<YaraRule | "new" | null>(null);
  const rules = useLoad(() => api.get<YaraRule[]>("/yara-rules"), []);
  const rs = useLoad(() => api.get<RulesetInfo>("/yara-ruleset"), [], { pollMs: 5000 });
  const act = useAction();
  const stale = rs.data?.ruleset && JSON.stringify(rs.data.ruleset.inputs) !== JSON.stringify(rs.data.inputs);
  const skipped = Object.entries(rs.data?.ruleset?.skipped ?? {});
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Règles YARA</h1>
          <p>
            Vos règles s'ajoutent à celles des <Link to="/sources">sources YARA</Link>. Le tout est compilé en un seul jeu, recompilé
            automatiquement à chaque changement, et appliqué aux fichiers des collectes. Elles peuvent aussi être embarquées dans un
            collecteur DFIR-ORC.
          </p>
        </div>
        {can("analyst") && (
          <button className="primary spacer" onClick={() => setEditing("new")}>
            Nouvelle règle
          </button>
        )}
      </div>

      <section className="panel">
        <div className="panel-head">
          <h2>Jeu de règles compilé</h2>
          {stale && <span className="badge busy spacer">Recompilation en attente</span>}
        </div>
        <div className="panel-body stack-s">
          {!rs.data?.ruleset ? (
            <span className="muted">Pas encore compilé.</span>
          ) : (
            <>
              <div className="row">
                <Seal k="ruleset" v={rs.data.ruleset.version} stale={!!stale} />
                <span>{rs.data.ruleset.files} fichiers de règles compilés</span>
                {Object.entries(rs.data.ruleset.inputs).map(([k, v]) => (
                  <Seal key={k} k={k} v={v} />
                ))}
              </div>
              {skipped.length > 0 && (
                <details>
                  <summary className="small">{skipped.length} fichier(s) ignoré(s) car incompatibles ou invalides</summary>
                  <div className="codebox" style={{ marginTop: 8 }}>
                    <pre>{skipped.map(([f, e]) => `${f}\n  ${e}`).join("\n")}</pre>
                  </div>
                </details>
              )}
            </>
          )}
        </div>
      </section>

      <ErrorNote error={rules.error || act.error} />
      <section className="panel">
        {rules.data && rules.data.length === 0 ? (
          <Empty title="Aucune règle personnelle">Ajoutez vos propres règles pour les appliquer à toutes les analyses.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Règle</th>
                  <th>Active</th>
                  <th>Modifiée</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rules.data?.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <b>{r.name}</b>
                      {r.description && <div className="muted small">{r.description}</div>}
                    </td>
                    <td>
                      <input
                        type="checkbox"
                        aria-label="Active"
                        disabled={!can("analyst")}
                        checked={r.enabled}
                        onChange={(e) =>
                          act.run(() => api.put(`/yara-rules/${r.id}`, { ...r, enabled: e.target.checked })).then(rules.reload)
                        }
                      />
                    </td>
                    <td className="small nowrap">
                      {fmtDate(r.updated_at)}
                      <div className="muted">{r.created_by}</div>
                    </td>
                    <td className="nowrap">
                      {can("analyst") && (
                        <>
                          <button className="small" onClick={() => setEditing(r)}>
                            Modifier
                          </button>{" "}
                          <button
                            className="small ghost danger"
                            onClick={() => window.confirm(`Supprimer ${r.name} ?`) && act.run(() => api.del(`/yara-rules/${r.id}`)).then(rules.reload)}
                          >
                            Supprimer
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {editing && (
        <RuleDialog
          rule={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            rules.reload();
            rs.reload();
          }}
        />
      )}
    </div>
  );
}
