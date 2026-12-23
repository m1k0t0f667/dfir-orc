import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useCan } from "../workspace";
import { RowMenu } from "../components/Menu";
import { Empty, ErrorNote, Modal, engineLabel, fmtDate, useAction, useConfirm, useLoad } from "../components/ui";
import { SigmaImportResult, SigmaRule, SigmaRuleInfo } from "../types";

const template = () => `title: Décrivez ce que la règle détecte
id: ${crypto.randomUUID()}
status: experimental
description: |
  Contexte, CVE visée, comment confirmer.
references:
  - https://
author: ""
date: ${new Date().toISOString().slice(0, 10)}
tags:
  - attack.initial-access
  - attack.t1190
logsource:
  category: webserver
detection:
  selection:
    cs-method: POST
    cs-uri-stem|endswith: '/vulnerable.aspx'
  condition: selection
falsepositives:
  - Inconnus
level: high
`;

type Check = { valid: boolean; error?: string; rules?: SigmaRuleInfo[] };

function RuleList({ rules }: { rules: SigmaRuleInfo[] }) {
  return (
    <ul className="small" style={{ margin: "4px 0 0", paddingLeft: 18 }}>
      {rules.map((r, i) => (
        <li key={i}>
          {r.title}{" "}
          <span className="muted">
            ({r.logsource}){r.level ? ` · ${r.level}` : ""}
          </span>{" "}
          {r.engine ? <span className="badge">{engineLabel[r.engine] ?? r.engine}</span> : <span className="badge warn">non évaluée</span>}
          {r.note && <span className="muted"> — {r.note}</span>}
        </li>
      ))}
    </ul>
  );
}

function RuleDialog({ rule, onClose, onSaved }: { rule?: SigmaRule; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(rule?.name ?? "");
  const [desc, setDesc] = useState(rule?.description ?? "");
  const [content, setContent] = useState(() => rule?.content ?? template());
  const [check, setCheck] = useState<Check | null>(null);
  const act = useAction();
  const save = () =>
    act
      .run(() =>
        rule
          ? api.put(`/sigma-rules/${rule.id}`, { name, description: desc, content })
          : api.post("/sigma-rules", { name, description: desc, content }),
      )
      .then((r) => r !== undefined && onSaved());
  return (
    <Modal
      wide
      title={rule ? `Modifier ${rule.name}` : "Nouvelle règle Sigma"}
      onClose={onClose}
      footer={
        <>
          <button onClick={() => act.run(() => api.post<Check>("/sigma-rules/validate", { content })).then((r) => r && setCheck(r))}>
            Vérifier la règle
          </button>
          <button className="primary" disabled={act.busy} onClick={save}>
            Enregistrer
          </button>
        </>
      }
    >
      <div className="stack">
        <div className="form-grid">
          <label className="field">
            Nom <span className="muted small">(par défaut : titre de la règle)</span>
            <input value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            Description
            <input value={desc} onChange={(e) => setDesc(e.target.value)} />
          </label>
        </div>
        <label className="field">
          Règle (YAML, plusieurs documents séparés par --- pour une corrélation)
          <textarea
            spellCheck={false}
            style={{ minHeight: 380 }}
            value={content}
            onChange={(e) => {
              setContent(e.target.value);
              setCheck(null);
            }}
          />
        </label>
        {check &&
          (check.valid ? (
            <div className="notice ok">
              Règle valide.
              <RuleList rules={check.rules ?? []} />
            </div>
          ) : (
            <div className="notice err">
              <pre>{check.error}</pre>
            </div>
          ))}
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

const statusLabel: Record<string, string> = { created: "ajoutée", updated: "mise à jour", unchanged: "inchangée", error: "refusée" };

function ImportDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [files, setFiles] = useState<File[]>([]);
  const [replace, setReplace] = useState(false);
  const [result, setResult] = useState<SigmaImportResult | null>(null);
  const act = useAction();
  const send = () => {
    const form = new FormData();
    files.forEach((f) => form.append("files", f, f.name));
    act.run(() => api.post<SigmaImportResult>(`/sigma-rules/import${replace ? "?replace=1" : ""}`, form)).then((r) => {
      if (r) {
        setResult(r);
        onDone();
      }
    });
  };
  const errors = result?.items.filter((i) => i.status === "error") ?? [];
  return (
    <Modal
      wide
      title="Importer des règles Sigma"
      onClose={onClose}
      footer={
        result ? (
          <button className="primary" onClick={onClose}>
            Fermer
          </button>
        ) : (
          <button className="primary" disabled={act.busy || files.length === 0} onClick={send}>
            {act.busy ? "Import…" : `Importer ${files.length || ""} fichier(s)`}
          </button>
        )
      }
    >
      <div className="stack">
        {!result ? (
          <>
            <p className="muted" style={{ margin: 0 }}>
              Fichiers <span className="mono">.yml</span> / <span className="mono">.yaml</span> (une règle ou une corrélation par fichier), ou archive{" "}
              <span className="mono">.zip</span> d'un dépôt de règles (SigmaHQ, CERT, éditeur). Chaque fichier est vérifié : les fichiers invalides sont
              signalés et ignorés, les autres importés. Le nom d'une règle est son titre.
            </p>
            <input type="file" multiple accept=".yml,.yaml,.zip" onChange={(e) => setFiles([...(e.target.files ?? [])])} />
            <label className="check">
              <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />
              Remplacer les règles existantes de même nom
            </label>
          </>
        ) : (
          <>
            <div className="notice ok">
              {result.created} règle(s) ajoutée(s), {result.updated} mise(s) à jour,{" "}
              {result.items.filter((i) => i.status === "unchanged").length} inchangée(s), {errors.length} refusée(s).
            </div>
            <div className="table-wrap" style={{ maxHeight: 360 }}>
              <table>
                <thead>
                  <tr>
                    <th>Fichier</th>
                    <th>Règle</th>
                    <th>Résultat</th>
                  </tr>
                </thead>
                <tbody>
                  {result.items.map((i, n) => (
                    <tr key={n}>
                      <td className="mono small">{i.file}</td>
                      <td className="small">{i.name}</td>
                      <td className="small">
                        <span className={`badge${i.status === "error" ? " warn" : ""}`}>{statusLabel[i.status]}</span>
                        {i.error && <div className="muted">{i.error}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

export default function SigmaPage() {
  const confirm = useConfirm();
  const can = useCan();
  const [editing, setEditing] = useState<SigmaRule | "new" | null>(null);
  const [importing, setImporting] = useState(false);
  const [filter, setFilter] = useState("");
  const rules = useLoad(() => api.get<SigmaRule[]>("/sigma-rules"), []);
  const act = useAction();
  const f = filter.trim().toLowerCase();
  const shown = (rules.data ?? []).filter(
    (r) => !f || r.name.toLowerCase().includes(f) || r.content.toLowerCase().includes(f) || r.description.toLowerCase().includes(f),
  );
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="sr-only">Règles Sigma</h1>
          <p>
            Règles maison ou importées (nouvelle CVE, règle d'un CERT), appliquées à côté des règles plateforme et des{" "}
            <Link to="/sources">sources Sigma</Link> : journaux web (Apache, nginx, IIS), journaux Linux, et journaux Windows EVTX via Chainsaw. Une
            modification marque les analyses concernées « à relancer ».
          </p>
        </div>
        {can("library.write") && (
          <div className="spacer row">
            {!!rules.data?.length && (
              <a className="btn" href="/api/sigma-rules/export" download>
                Exporter (.zip)
              </a>
            )}
            <button onClick={() => setImporting(true)}>Importer…</button>
            <button className="primary" onClick={() => setEditing("new")}>
              Nouvelle règle
            </button>
          </div>
        )}
      </div>

      <ErrorNote error={rules.error || act.error} />
      <section className="panel">
        {rules.data && rules.data.length === 0 ? (
          <Empty title="Aucune règle Sigma maison">
            Écrivez une règle ou importez des fichiers .yml (ou un .zip) pour les appliquer à toutes les analyses.
          </Empty>
        ) : (
          <>
            {(rules.data?.length ?? 0) > 10 && (
              <div className="panel-body">
                <input placeholder="Filtrer (nom, contenu, CVE…)" value={filter} onChange={(e) => setFilter(e.target.value)} />
              </div>
            )}
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Règle</th>
                    <th>Moteurs</th>
                    <th>Active</th>
                    <th>Modifiée</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {shown.map((r) => {
                    const engines = [...new Set(r.rules.map((i) => i.engine).filter(Boolean))];
                    return (
                      <tr key={r.id}>
                        <td>
                          <b>{r.name}</b>
                          {r.description && <div className="muted small">{r.description}</div>}
                          {r.error && <div className="notice err small">{r.error}</div>}
                          {r.rules.length > 1 && (
                            <details>
                              <summary className="small">{r.rules.length} règles</summary>
                              <RuleList rules={r.rules} />
                            </details>
                          )}
                          {r.rules.length === 1 && r.rules[0].note && <div className="muted small">{r.rules[0].note}</div>}
                        </td>
                        <td className="small">
                          {engines.length ? engines.map((e) => <div key={e}>{engineLabel[e] ?? e}</div>) : <span className="badge warn">aucun</span>}
                        </td>
                        <td>
                          <input
                            type="checkbox"
                            aria-label="Active"
                            disabled={!can("library.write")}
                            checked={r.enabled}
                            onChange={(e) => act.run(() => api.patch(`/sigma-rules/${r.id}`, { enabled: e.target.checked })).then(rules.reload)}
                          />
                        </td>
                        <td className="small nowrap">
                          {fmtDate(r.updated_at)}
                          <div className="muted">{r.created_by}</div>
                        </td>
                        <td className="row-actions">
                          {can("library.write") && (
                            <>
                              <button className="small" onClick={() => setEditing(r)}>
                                Modifier
                              </button>
                              <RowMenu
                                label={`Actions de ${r.name}`}
                                items={[
                                  {
                                    label: "Supprimer…",
                                    danger: true,
                                    onSelect: () =>
                                      confirm({
                                        title: `Supprimer ${r.name} ?`,
                                        text: "Elle ne sera plus appliquée aux prochaines analyses.",
                                        action: "Supprimer la règle",
                                        danger: true,
                                      }, () => act.run(() => api.del(`/sigma-rules/${r.id}`)).then(rules.reload)),
                                  },
                                ]}
                              />
                            </>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
      {editing && (
        <RuleDialog
          rule={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            rules.reload();
          }}
        />
      )}
      {importing && <ImportDialog onClose={() => setImporting(false)} onDone={rules.reload} />}
    </div>
  );
}
