import { useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api, upload } from "../api";
import { useAuth } from "../auth";
import { Empty, ErrorNote, Modal, SevBar, SevCounts, Status, fmtDate, fmtSize, osLabel, useLoad } from "../components/ui";
import { Case, Collection } from "../types";

const busy = (c: Collection) => ["uploading", "uploaded", "extracting"].includes(c.status) || c.active_runs > 0;

export const formatLabel: Record<string, string> = {
  velociraptor: "Velociraptor",
  orc: "DFIR-ORC",
  uac: "UAC",
  memory: "Image mémoire",
  generic: "Archive",
  unknown: "—",
};

export function CollectionsTable({ caseId, refreshKey }: { caseId?: number; refreshKey?: number }) {
  const nav = useNavigate();
  const { data, error } = useLoad(() => api.get<Collection[]>("/collections", { case_id: caseId }), [caseId, refreshKey], {
    pollMs: 3000,
    pollWhile: (d) => d.some(busy),
  });
  if (error) return <ErrorNote error={error} />;
  if (data && data.length === 0)
    return <Empty title="Aucune collecte">Importez l'archive produite par un collecteur Velociraptor ou DFIR-ORC.</Empty>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Collecte</th>
            <th>Machine</th>
            <th>Format</th>
            <th>État</th>
            <th>Détections</th>
            <th style={{ width: 140 }}>Répartition</th>
            <th>Importée</th>
          </tr>
        </thead>
        <tbody>
          {data?.map((c) => (
            <tr key={c.id} className="clickable" onClick={() => nav(`/collections/${c.id}`)}>
              <td>
                <Link to={`/collections/${c.id}`}>{c.name}</Link>
                <div className="muted small">
                  {fmtSize(c.size)}
                  {c.case_name && !caseId && ` · ${c.case_name}`}
                </div>
              </td>
              <td>
                {c.hostname || "—"}
                {c.os && <div className="muted small">{osLabel[c.os] ?? c.os}</div>}
              </td>
              <td>{formatLabel[c.format] ?? c.format}</td>
              <td>
                {c.status === "ready" && c.active_runs > 0 ? <Status s="running" label="Analyse en cours" /> : <Status s={c.status} />}
              </td>
              <td>
                <SevCounts counts={c.findings} />
              </td>
              <td>
                <SevBar counts={c.findings} />
              </td>
              <td className="nowrap">
                {fmtDate(c.created_at)}
                <div className="muted small">{c.uploaded_by}</div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function UploadDialog({ caseId, onClose, onDone }: { caseId?: string; onClose: () => void; onDone: (c: Collection) => void }) {
  const cases = useLoad(() => api.get<Case[]>("/cases"), []);
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [hostname, setHostname] = useState("");
  const [password, setPassword] = useState("");
  const [cid, setCid] = useState(caseId ?? "");
  const [progress, setProgress] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<() => void>(undefined);

  const start = () => {
    if (!file) return;
    const form = new FormData();
    // Text fields first: the server reads them before streaming the file.
    if (cid) form.append("case_id", cid);
    if (name) form.append("name", name);
    if (hostname) form.append("hostname", hostname);
    if (password) form.append("password", password);
    form.append("file", file);
    setError(null);
    setProgress(0);
    const u = upload<Collection>("/collections", form, setProgress);
    abortRef.current = u.abort;
    u.promise.then(onDone).catch((e) => {
      setError(e.message);
      setProgress(null);
    });
  };

  return (
    <Modal
      title="Importer une collecte"
      onClose={() => {
        abortRef.current?.();
        onClose();
      }}
      footer={
        <button className="primary" disabled={!file || progress !== null} onClick={start}>
          Importer et analyser
        </button>
      }
    >
      <div className="stack">
        <label className="field">
          Archive ou image mémoire
          <input
            type="file"
            accept=".zip,.7z,.tar,.gz,.tgz,.raw,.mem,.vmem,.lime,.dmp,.core,.elf,.avml"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
          <span className="hint">
            ZIP d'un collecteur Velociraptor, archive(s) <code>ORC_*.7z</code> de DFIR-ORC, archive UAC, ZIP/7z contenant des
            journaux EVTX, ou image mémoire (<code>.raw</code>, <code>.mem</code>, <code>.vmem</code>, <code>.lime</code>, vidage
            sur incident <code>.dmp</code>…).
          </span>
        </label>
        <div className="form-grid">
          <label className="field">
            Nom <span className="hint">par défaut : nom du fichier</span>
            <input value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            Machine <span className="hint">détectée automatiquement si possible</span>
            <input value={hostname} onChange={(e) => setHostname(e.target.value)} />
          </label>
          <label className="field">
            Mot de passe <span className="hint">si l'archive est chiffrée</span>
            <input value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="off" />
          </label>
          <label className="field">
            Dossier
            <select value={cid} onChange={(e) => setCid(e.target.value)}>
              <option value="">Aucun</option>
              {cases.data?.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </label>
        </div>
        {progress !== null && (
          <div className="stack-s">
            <div className="progress">
              <span style={{ transform: `scaleX(${progress})` }} />
            </div>
            <span className="small muted">
              Envoi {Math.round(progress * 100)} %{file && ` de ${fmtSize(file.size)}`}
            </span>
          </div>
        )}
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

export default function Collections() {
  const { can } = useAuth();
  const nav = useNavigate();
  const [params] = useSearchParams();
  const [uploading, setUploading] = useState(!!params.get("case_id"));
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="sr-only">Collectes</h1>
          <p>
            Analysées à l'import : Hayabusa et Chainsaw sur les EVTX, YARA sur les fichiers, Sigma sur les journaux Apache, nginx et PHP.
          </p>
        </div>
        {can("analyst") && (
          <button className="primary spacer" onClick={() => setUploading(true)}>
            Importer une collecte
          </button>
        )}
      </div>
      <section className="panel">
        <CollectionsTable />
      </section>
      {uploading && (
        <UploadDialog
          caseId={params.get("case_id") ?? undefined}
          onClose={() => setUploading(false)}
          onDone={(c) => nav(`/collections/${c.id}`)}
        />
      )}
    </div>
  );
}
