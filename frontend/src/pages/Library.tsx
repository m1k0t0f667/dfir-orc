import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useCan } from "../workspace";
import { RowMenu } from "../components/Menu";
import { Empty, ErrorNote, Modal, fmtDate, useAction, useConfirm, useLoad } from "../components/ui";
import { CollectorProfile, CustomArtifact, SealingKey } from "../types";

type Tab = "profiles" | "keys" | "artifacts";

type ImportReport = {
  profiles: string[];
  certificates: string[];
  custom_artifacts: string[];
  yara_rules: string[];
  warnings: string[];
};

function Profiles() {
  const confirm = useConfirm();
  const can = useCan();
  const { data, error, reload } = useLoad(() => api.get<CollectorProfile[]>("/collector-profiles"), []);
  const act = useAction();
  const [report, setReport] = useState<ImportReport | null>(null);
  const importFile = async (file: File) => {
    let bundle: unknown;
    try {
      bundle = JSON.parse(await file.text());
    } catch {
      throw new Error("Fichier JSON illisible");
    }
    setReport(await api.post<ImportReport>("/collector-profiles/import", bundle));
    reload();
  };
  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <h2>Profils de collecte</h2>
          <div className="muted small">
            Une configuration enregistrée (artefacts, paramètres, chiffrement) qu'on décline pour chaque cible depuis le constructeur.
            L'export JSON se réimporte dans une autre instance DFIR Lab (certificats publics, artefacts maison et règles YARA inclus, jamais
            de clé privée) ; l'export Velociraptor rejoue le profil sur un serveur Velociraptor.
          </div>
        </div>
        {can("library.write") && (
          <div className="spacer row">
            {!!data?.length && (
              <a className="btn small" href="/api/collector-profiles/export" download>
                Exporter tous les profils
              </a>
            )}
            <label className="btn small">
              Importer…
              <input
                type="file"
                accept=".json,application/json"
                hidden
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  if (f) act.run(() => importFile(f));
                }}
              />
            </label>
          </div>
        )}
      </div>
      <ErrorNote error={error || act.error} />
      {report && (
        <div className={report.warnings.length ? "notice warn" : "notice ok"}>
          <b>Import terminé :</b> {report.profiles.length} profil(s) ({report.profiles.join(", ")})
          {report.certificates.length > 0 && `, ${report.certificates.length} certificat(s)`}
          {report.custom_artifacts.length > 0 && `, ${report.custom_artifacts.length} artefact(s) maison`}
          {report.yara_rules.length > 0 && `, ${report.yara_rules.length} règle(s) YARA`}.
          {report.warnings.length > 0 && (
            <ul className="small">
              {report.warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          )}{" "}
          <button className="small ghost" onClick={() => setReport(null)}>
            Fermer
          </button>
        </div>
      )}
      {data && data.length === 0 ? (
        <Empty title="Aucun profil">
          Composez un collecteur dans le <Link to="/collectors/new">constructeur</Link> puis enregistrez-le comme profil.
        </Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Profil</th>
                <th>Outil</th>
                <th>Contenu</th>
                <th>Modifié</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data?.map((p) => {
                const v = p.options.velociraptor;
                return (
                  <tr key={p.id}>
                    <td>
                      <b>{p.name}</b>
                      {p.description && <div className="muted small">{p.description}</div>}
                    </td>
                    <td>{p.tool === "orc" ? "DFIR-ORC" : "Velociraptor"}</td>
                    <td className="small">
                      {v && (
                        <>
                          {v.artifacts.length} artefacts
                          {v.encryption_key_id ? " · scellé par certificat" : v.password ? " · mot de passe" : ""}
                        </>
                      )}
                      {p.options.orc && `${p.options.orc.archives?.length || "toutes les"} archives`}
                    </td>
                    <td className="small nowrap">
                      {fmtDate(p.updated_at)}
                      <div className="muted">{p.created_by}</div>
                    </td>
                    <td className="row-actions">
                      <Link className="btn small" to={`/collectors/new?profile=${p.id}`}>
                        Générer
                      </Link>
                      {can("library.write") && (
                        <RowMenu
                          label={`Actions du profil ${p.name}`}
                          items={[
                            { label: "Exporter en JSON (DFIR Lab)", href: `/api/collector-profiles/export?id=${p.id}`, download: true },
                            !!v && { label: "Exporter pour un serveur Velociraptor (ZIP)", href: `/api/collector-profiles/${p.id}/velociraptor-export`, download: true },
                            "separator",
                            {
                              label: "Supprimer…",
                              danger: true,
                              onSelect: () =>
                                confirm({ title: `Supprimer le profil ${p.name} ?`, text: "Les collecteurs déjà générés depuis ce profil ne changent pas.", action: "Supprimer le profil", danger: true }, () => act.run(() => api.del(`/collector-profiles/${p.id}`)).then(reload)),
                            },
                          ]}
                        />
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function KeyDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState("");
  const [cert, setCert] = useState("");
  const [priv, setPriv] = useState("");
  const act = useAction();
  return (
    <Modal
      wide
      title="Ajouter un certificat de scellement"
      onClose={onClose}
      footer={
        <button
          className="primary"
          disabled={act.busy || !name || !cert}
          onClick={() =>
            act.run(() => api.post("/encryption-keys", { name, certificate: cert, private_key: priv })).then((r) => r !== undefined && onDone())
          }
        >
          Ajouter
        </button>
      }
    >
      <div className="stack">
        <label className="field">
          Nom
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="APHP — collectes clients" />
        </label>
        <label className="field">
          Certificat public <span className="hint">PEM, -----BEGIN CERTIFICATE-----. Embarqué dans les collecteurs.</span>
          <textarea style={{ minHeight: 160 }} value={cert} onChange={(e) => setCert(e.target.value)} spellCheck={false} />
        </label>
        <label className="field">
          Clé privée <span className="hint">optionnelle — permet de déchiffrer automatiquement les collectes à l'import</span>
          <textarea style={{ minHeight: 120 }} value={priv} onChange={(e) => setPriv(e.target.value)} spellCheck={false} autoComplete="off" />
        </label>
        <div className="notice warn small">
          La clé privée est stockée dans la base de la plateforme et n'est jamais renvoyée par l'interface. Sans elle, les collectes scellées
          restent déchiffrables avec votre outillage habituel (decrypt.sh / decrypt.ps1).
        </div>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

function PrivateKeyDialog({ k, onClose, onDone }: { k: SealingKey; onClose: () => void; onDone: () => void }) {
  const [priv, setPriv] = useState("");
  const act = useAction();
  return (
    <Modal
      title={`Clé privée — ${k.name}`}
      onClose={onClose}
      footer={
        <>
          {k.has_private_key && (
            <button className="danger" onClick={() => act.run(() => api.put(`/encryption-keys/${k.id}/private-key`, { private_key: "" })).then((r) => r !== undefined && onDone())}>
              Retirer la clé privée
            </button>
          )}
          <button
            className="primary"
            disabled={!priv || act.busy}
            onClick={() => act.run(() => api.put(`/encryption-keys/${k.id}/private-key`, { private_key: priv })).then((r) => r !== undefined && onDone())}
          >
            Enregistrer
          </button>
        </>
      }
    >
      <div className="stack">
        <label className="field">
          Clé privée PEM <span className="hint">elle doit correspondre au certificat</span>
          <textarea style={{ minHeight: 160 }} value={priv} onChange={(e) => setPriv(e.target.value)} spellCheck={false} autoComplete="off" />
        </label>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

function Keys() {
  const confirm = useConfirm();
  const can = useCan();
  const { data, error, reload } = useLoad(() => api.get<SealingKey[]>("/encryption-keys"), []);
  const [adding, setAdding] = useState(false);
  const [privFor, setPrivFor] = useState<SealingKey | null>(null);
  const act = useAction();
  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <h2>Certificats de scellement</h2>
          <div className="muted small">
            Un collecteur scellé chiffre sa collecte avec ce certificat : seul le détenteur de la clé privée peut l'ouvrir.
          </div>
        </div>
        {can("keys.manage") && (
          <button className="primary spacer" onClick={() => setAdding(true)}>
            Ajouter un certificat
          </button>
        )}
      </div>
      <ErrorNote error={error || act.error} />
      {data && data.length === 0 ? (
        <Empty title="Aucun certificat" />
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Certificat</th>
                <th>Empreinte SHA-256</th>
                <th>Expire</th>
                <th>Déchiffrement à l'import</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data?.map((k) => (
                <tr key={k.id}>
                  <td>
                    <b>{k.name}</b>
                    <div className="muted small">{k.subject}</div>
                    <div className="muted small">{k.in_use} collecteur(s)</div>
                  </td>
                  <td className="mono small" style={{ maxWidth: 260, overflowWrap: "anywhere" }}>
                    {k.fingerprint}
                  </td>
                  <td className="small nowrap">{fmtDate(k.not_after)}</td>
                  <td>{k.has_private_key ? <span className="badge ok">Automatique</span> : <span className="badge">Clé privée absente</span>}</td>
                  <td className="row-actions">
                    {can("keys.manage") && (
                      <>
                        <button className="small" onClick={() => setPrivFor(k)}>
                          Clé privée
                        </button>
                        <RowMenu
                          label={`Actions de ${k.name}`}
                          items={[
                            {
                              label: "Supprimer…",
                              danger: true,
                              onSelect: () =>
                                confirm({
                                  title: `Supprimer le certificat ${k.name} ?`,
                                  text: "Les collecteurs existants restent scellés avec lui : gardez sa clé privée ailleurs pour ouvrir leurs archives.",
                                  action: "Supprimer le certificat",
                                  danger: true,
                                }, () => act.run(() => api.del(`/encryption-keys/${k.id}`)).then(reload)),
                            },
                          ]}
                        />
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {adding && (
        <KeyDialog
          onClose={() => setAdding(false)}
          onDone={() => {
            setAdding(false);
            reload();
          }}
        />
      )}
      {privFor && (
        <PrivateKeyDialog
          k={privFor}
          onClose={() => setPrivFor(null)}
          onDone={() => {
            setPrivFor(null);
            reload();
          }}
        />
      )}
    </section>
  );
}

const ARTIFACT_TEMPLATE = `name: Custom.Linux.Example
description: |
  Décrivez ce que collecte l'artefact.
type: CLIENT
parameters:
  - name: Glob
    default: /etc/*.conf
sources:
  - precondition: SELECT OS FROM info() WHERE OS = 'linux'
    query: |
      SELECT OSPath, Size, Mtime, upload(file=OSPath) AS Upload
      FROM glob(globs=Glob)
`;

function ArtifactDialog({ a, onClose, onDone }: { a?: CustomArtifact; onClose: () => void; onDone: () => void }) {
  const [def, setDef] = useState(a?.definition ?? ARTIFACT_TEMPLATE);
  const act = useAction();
  return (
    <Modal
      wide
      title={a ? `Modifier ${a.name}` : "Nouvel artefact Velociraptor"}
      onClose={onClose}
      footer={
        <button
          className="primary"
          disabled={act.busy}
          onClick={() =>
            act.run(() => (a ? api.put(`/custom-artifacts/${a.id}`, { definition: def }) : api.post("/custom-artifacts", { definition: def }))).then(
              (r) => r !== undefined && onDone(),
            )
          }
        >
          Vérifier et enregistrer
        </button>
      }
    >
      <div className="stack">
        <textarea style={{ minHeight: 420 }} value={def} onChange={(e) => setDef(e.target.value)} spellCheck={false} />
        <span className="muted small">La définition est vérifiée par Velociraptor (`artifacts verify`) puis ajoutée au catalogue du constructeur.</span>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

function Artifacts() {
  const confirm = useConfirm();
  const can = useCan();
  const { data, error, reload } = useLoad(() => api.get<CustomArtifact[]>("/custom-artifacts"), []);
  const [editing, setEditing] = useState<CustomArtifact | "new" | null>(null);
  const act = useAction();
  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <h2>Artefacts personnalisés</h2>
          <div className="muted small">Définitions Velociraptor maintenues ici, en plus du catalogue officiel et des sources d'artefacts.</div>
        </div>
        {can("library.write") && (
          <button className="primary spacer" onClick={() => setEditing("new")}>
            Nouvel artefact
          </button>
        )}
      </div>
      <ErrorNote error={error || act.error} />
      {data && data.length === 0 ? (
        <Empty title="Aucun artefact personnalisé" />
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Artefact</th>
                <th>Actif</th>
                <th>Modifié</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data?.map((a) => (
                <tr key={a.id}>
                  <td className="mono">{a.name}</td>
                  <td>
                    <input
                      type="checkbox"
                      aria-label="Actif"
                      disabled={!can("library.write")}
                      checked={a.enabled}
                      onChange={(e) => act.run(() => api.put(`/custom-artifacts/${a.id}`, { definition: a.definition, enabled: e.target.checked })).then(reload)}
                    />
                  </td>
                  <td className="small nowrap">
                    {fmtDate(a.updated_at)}
                    <div className="muted">{a.created_by}</div>
                  </td>
                  <td className="row-actions">
                    {can("library.write") && (
                      <>
                        <button className="small" onClick={() => setEditing(a)}>
                          Modifier
                        </button>
                        <RowMenu
                          label={`Actions de ${a.name}`}
                          items={[
                            {
                              label: "Supprimer…",
                              danger: true,
                              onSelect: () =>
                                confirm({ title: `Supprimer ${a.name} ?`, text: "L'artefact ne sera plus proposé dans le constructeur. Les collecteurs déjà générés le gardent.", action: "Supprimer l'artefact", danger: true }, () => act.run(() => api.del(`/custom-artifacts/${a.id}`)).then(reload)),
                            },
                          ]}
                        />
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <ArtifactDialog
          a={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onDone={() => {
            setEditing(null);
            reload();
          }}
        />
      )}
    </section>
  );
}

export default function LibraryPage() {
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "profiles";
  const set = (t: Tab) => setParams({ tab: t });
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="sr-only">Bibliothèque</h1>
        </div>
      </div>
      <div className="tabs">
        <button className={tab === "profiles" ? "on" : ""} onClick={() => set("profiles")}>
          Profils
        </button>
        <button className={tab === "keys" ? "on" : ""} onClick={() => set("keys")}>
          Certificats de scellement
        </button>
        <button className={tab === "artifacts" ? "on" : ""} onClick={() => set("artifacts")}>
          Artefacts personnalisés
        </button>
      </div>
      {tab === "profiles" && <Profiles />}
      {tab === "keys" && <Keys />}
      {tab === "artifacts" && <Artifacts />}
    </div>
  );
}
