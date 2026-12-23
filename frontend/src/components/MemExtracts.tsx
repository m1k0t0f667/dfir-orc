import { useState } from "react";
import { api } from "../api";
import { useCan } from "../workspace";
import { ErrorNote, fmtDate, fmtSize, useAction, useConfirm, useLoad } from "./ui";

// Files taken out of a memory image for one process (ADR 0034).

type ExtractKind = "exe" | "injected" | "files";

export type MemExtract = {
  id: number;
  image: string;
  os: string;
  kind: ExtractKind;
  pid: number;
  process: string;
  status: "queued" | "running" | "done" | "failed";
  /** Why it failed; on a finished extraction, what could not be written. */
  error?: string;
  /** source: the file a mapping is backed by, when Volatility says it. */
  files: { name: string; size: number; sha256: string; source?: string }[];
  size: number;
  requested_by: string;
  requested_at: string;
  finished_at: string | null;
};

export type MemExtractList = { images: { file: string; os: string; kinds: ExtractKind[] }[]; extracts: MemExtract[] };

const kinds: Record<ExtractKind, { label: string; hint: string }> = {
  exe: { label: "Exécutable", hint: "Le programme tel qu'il est chargé en mémoire. Sous Linux, le premier fichier ELF que le processus projette." },
  injected: { label: "Régions suspectes", hint: "Les zones de mémoire exécutables sans fichier derrière elles (malfind)." },
  files: { label: "Fichiers chargés", hint: "Les bibliothèques et les fichiers que le processus a en mémoire. Peut être long et volumineux." },
};

/** The archive is encrypted so that an antivirus leaves the download alone. */
export const MEM_EXTRACT_PASSWORD = "infected";

const active = (e: MemExtract) => e.status === "queued" || e.status === "running";

/** The image a memory process was read from: "Mémoire/Processus (scan) (mem/poste.raw)". */
function imageOf(refs: string[] | undefined) {
  for (const r of refs ?? []) {
    const m = r.startsWith("Mémoire/") && r.match(/\(([^()]+)\)$/);
    if (m) return m[1];
  }
  return "";
}

export default function MemExtracts({ cid, pid, name, refs }: { cid: number; pid: number; name: string; refs?: string[] }) {
  const can = useCan();
  const act = useAction();
  const confirm = useConfirm();
  const [chosen, setChosen] = useState("");
  const list = useLoad(() => api.get<MemExtractList>(`/collections/${cid}/memory/extracts`), [cid], {
    pollMs: 3000,
    pollWhile: (d) => d.extracts.some((e) => e.pid === pid && active(e)),
  });
  const images = list.data?.images.filter((i) => i.kinds.length > 0) ?? [];
  const mine = list.data?.extracts.filter((e) => e.pid === pid) ?? [];
  if (list.data && images.length === 0 && mine.length === 0) return null;
  const guess = imageOf(refs);
  const image = images.find((i) => i.file === (chosen || guess)) ?? (images.length === 1 ? images[0] : undefined);
  const ask = (kind: ExtractKind) =>
    act.run(() => api.post(`/collections/${cid}/memory/extracts`, { pid, kind, image: image!.file, process: name })).then(() => list.reload());
  return (
    <section className="stack" aria-label="Extraction depuis la mémoire">
      <h3>Extraire de la mémoire</h3>
      <p className="muted small" style={{ margin: 0 }}>
        Volatility relit l'image mémoire et en sort ce que ce processus y a laissé. Le résultat se télécharge dans une archive ZIP chiffrée, mot
        de passe <span className="mono">{MEM_EXTRACT_PASSWORD}</span> : ces fichiers peuvent être malveillants.
      </p>
      <ErrorNote error={list.error ?? act.error} />
      {can("collections.write") && images.length > 0 && (
        <>
          {images.length > 1 && (
            <label className="small">
              Image mémoire{" "}
              <select value={image?.file ?? ""} onChange={(e) => setChosen(e.target.value)}>
                {!image && <option value="">Choisir…</option>}
                {images.map((i) => (
                  <option key={i.file} value={i.file}>
                    {i.file}
                  </option>
                ))}
              </select>
            </label>
          )}
          <div className="row" style={{ flexWrap: "wrap" }}>
            {(image?.kinds ?? []).map((k) => (
              <button
                key={k}
                className="small"
                title={kinds[k].hint}
                disabled={act.busy || mine.some((e) => e.kind === k && e.image === image!.file && active(e))}
                onClick={() => ask(k)}
              >
                {kinds[k].label}
              </button>
            ))}
          </div>
        </>
      )}
      {mine.length > 0 && (
        <ul className="extracts">
          {mine.map((e) => (
            <li key={e.id}>
              <div className="row" style={{ flexWrap: "wrap" }}>
                <b className="small">{kinds[e.kind]?.label ?? e.kind}</b>
                {e.status === "queued" && <span className="badge busy">En attente</span>}
                {e.status === "running" && <span className="badge busy">En cours</span>}
                {e.status === "failed" && <span className="badge err">Échec</span>}
                {e.status === "done" && (
                  <span className="small">{e.files.length === 0 ? "Rien à extraire" : `${e.files.length} fichier${e.files.length > 1 ? "s" : ""}, ${fmtSize(e.size)}`}</span>
                )}
                <span style={{ flex: 1 }} />
                {e.status === "done" && e.files.length > 0 && can("evidence.download") && (
                  <a className="btn small" href={`/api/collections/${cid}/memory/extracts/${e.id}/download`} download>
                    Télécharger
                  </a>
                )}
                {!active(e) && can("collections.write") && (
                  <button
                    className="small"
                    disabled={act.busy}
                    onClick={() =>
                      confirm(
                        {
                          title: "Supprimer cette extraction ?",
                          text: "Les fichiers extraits sont supprimés du serveur. L'image mémoire reste en place : l'extraction peut être redemandée.",
                          action: "Supprimer",
                          danger: true,
                        },
                        () => act.run(() => api.del(`/collections/${cid}/memory/extracts/${e.id}`)).then(() => list.reload()),
                      )
                    }
                  >
                    Supprimer
                  </button>
                )}
              </div>
              <div className="muted small">
                {images.length > 1 && <span className="mono">{e.image} · </span>}
                demandée par {e.requested_by || "?"} le {fmtDate(e.requested_at)}
              </div>
              {e.status === "failed" && <div className="small extract-error">{e.error}</div>}
              {e.status === "done" && e.error && <div className="small muted">{e.error}</div>}
              {e.files.length > 0 && (
                <details>
                  <summary className="small">Fichiers et empreintes SHA-256</summary>
                  <ul className="extract-files mono small">
                    {e.files.map((f) => (
                      <li key={f.name}>
                        <span style={{ overflowWrap: "anywhere" }}>{f.name}</span> <span className="muted">{fmtSize(f.size)}</span>
                        {f.source && <div style={{ overflowWrap: "anywhere" }}>{f.source}</div>}
                        <div className="muted" style={{ overflowWrap: "anywhere" }}>
                          {f.sha256}
                        </div>
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
