import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api";
import { useCan } from "../workspace";
import { RowMenu } from "../components/Menu";
import { Empty, ErrorNote, Seal, Status, fmtDate, fmtSize, osLabel, useAction, useConfirm, useLoad } from "../components/ui";
import { Collector } from "../types";

const busy = (s: string) => s === "queued" || s === "building";

export const toolLabel = (t: Collector["tool"]) => (t === "orc" ? "DFIR-ORC" : t === "uac" ? "UAC" : "Velociraptor");

export function targetLabel(c: Pick<Collector, "tool" | "os" | "arch">) {
  if (c.tool === "orc") return "Windows x86/x64";
  if (c.tool === "uac") return "Linux, macOS, ESXi, AIX, Solaris, BSD";
  return `${osLabel[c.os] ?? c.os} ${c.arch === "amd64" ? "x64" : "ARM64"}`;
}

export function CollectorsTable({ caseId }: { caseId?: number }) {
  const nav = useNavigate();
  const { data, error } = useLoad(() => api.get<Collector[]>("/collectors", { case_id: caseId }), [caseId], {
    pollMs: 3000,
    pollWhile: (d) => d.some((c) => busy(c.status)),
  });
  if (error) return <ErrorNote error={error} />;
  if (data && data.length === 0)
    return (
      <Empty title="Aucun collecteur">
        <Link to={`/collectors/new${caseId ? `?case_id=${caseId}` : ""}`}>Créer un collecteur</Link> pour l'exécuter sur une machine
        à investiguer.
      </Empty>
    );
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Collecteur</th>
            <th>Outil</th>
            <th>Cible</th>
            <th>État</th>
            <th>Taille</th>
            <th>Généré</th>
          </tr>
        </thead>
        <tbody>
          {data?.map((c) => (
            <tr key={c.id} className="clickable" onClick={() => nav(`/collectors/${c.id}`)}>
              <td>
                <Link to={`/collectors/${c.id}`}>{c.name}</Link>
                {c.case_name && !caseId && <div className="muted small">{c.case_name}</div>}
              </td>
              <td>{toolLabel(c.tool)}</td>
              <td className="nowrap">{targetLabel(c)}</td>
              <td>
                <div className="row" style={{ gap: 6 }}>
                  <Status s={c.status} />
                  {c.outdated && <span className="badge warn">Outils mis à jour depuis</span>}
                </div>
              </td>
              <td className="nowrap">{fmtSize(c.file_size)}</td>
              <td className="nowrap">
                {fmtDate(c.built_at ?? c.created_at)}
                <div className="muted small">{c.created_by}</div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Collectors() {
  const can = useCan();
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="sr-only">Collecteurs</h1>
          <p>
            À lancer sur les machines à investiguer. L'archive produite s'importe dans <Link to="/collections">Collectes</Link>.
          </p>
        </div>
        {can("collectors.write", "any") && (
          <Link className="btn primary spacer" to="/collectors/new">
            Créer un collecteur
          </Link>
        )}
      </div>
      <section className="panel">
        <CollectorsTable />
      </section>
    </div>
  );
}

function RunInstructions({ c }: { c: Collector }) {
  const f = c.file_name;
  if (c.tool === "orc")
    return (
      <div className="stack-s">
        <p style={{ margin: 0 }}>
          Copiez le binaire sur la machine Windows et lancez-le dans une invite de commandes <b>administrateur</b>. Les archives{" "}
          <code>ORC_*.7z</code> sont écrites dans le répertoire courant (ou celui passé avec <code>/out=</code>).
        </p>
        <div className="codebox">
          <pre>{`${f}\n${f} /out=D:\\collecte`}</pre>
        </div>
        <p className="muted small" style={{ margin: 0 }}>
          Importez ensuite les fichiers <code>ORC_*.7z</code> (ou une archive les regroupant). La capsule choisit automatiquement le
          binaire x86 ou x64 ; sur Windows ARM64 elle s'exécute via l'émulation x64.
        </p>
      </div>
    );
  if (c.tool === "uac") {
    const dir = f.replace(/\.tar\.gz$/, "");
    const u = c.options.uac;
    return (
      <div className="stack-s">
        <p style={{ margin: 0 }}>
          Copiez l'archive sur la machine, décompressez-la et lancez la collecte en <b>root</b>, en écrivant le résultat hors des disques à
          préserver (clé USB, partage monté) :
        </p>
        <div className="codebox">
          <pre>{`tar xzf ${f}
sudo sh ${dir}/collect.sh /mnt/usb`}</pre>
        </div>
        <p className="muted small" style={{ margin: 0 }}>
          Il produit <code>uac-&lt;machine&gt;-&lt;os&gt;-&lt;date&gt;.{u?.password ? "zip" : "tar.gz"}</code> et son journal{" "}
          <code>.log</code> : importez l'archive telle quelle, ou un zip contenant les deux pour conserver le journal d'acquisition.
          {u?.password && " L'archive est chiffrée (la commande zip doit exister sur la machine) : indiquez le mot de passe lors de l'import."}
          {" "}Seul un shell POSIX est requis : UAC embarque ses propres outils pour les systèmes qui en manquent.
        </p>
      </div>
    );
  }
  const pw = c.options.velociraptor?.password;
  let cmd = "";
  if (c.os === "windows") cmd = `.\\${f}`;
  else if (c.os === "linux") cmd = `chmod +x ./${f}\nsudo ./${f}`;
  else cmd = `chmod +x ./${f}\nxattr -d com.apple.quarantine ./${f} 2>/dev/null\ncodesign --force -s - ./${f}   # signature ad hoc requise sur Apple Silicon\nsudo ./${f}`;
  return (
    <div className="stack-s">
      <p style={{ margin: 0 }}>Exécutez le collecteur avec des droits administrateur / root :</p>
      <div className="codebox">
        <pre>{cmd}</pre>
      </div>
      <p className="muted small" style={{ margin: 0 }}>
        Il produit une archive <code>Collection-&lt;machine&gt;-&lt;date&gt;.zip</code> à importer telle quelle.
        {c.os === "linux" && c.arch === "arm64" && " Le binaire Linux ARM64 requiert glibc 2.38 ou plus récent."}
        {pw && " L'archive est chiffrée : indiquez le mot de passe lors de l'import."}
        {c.options.velociraptor?.encryption_key_id
          ? " L'archive est scellée par certificat : elle est déchiffrée automatiquement à l'import si la clé privée est enregistrée dans la bibliothèque."
          : ""}
      </p>
    </div>
  );
}

export function CollectorDetail() {
  const confirm = useConfirm();
  const { id } = useParams();
  const can = useCan();
  const nav = useNavigate();
  const act = useAction();
  const { data, error, reload } = useLoad(() => api.get<Collector>(`/collectors/${id}`), [id], {
    pollMs: 2000,
    pollWhile: (d) => busy(d.status),
  });
  if (!data) return <ErrorNote error={error} />;
  const c = data;
  const v = c.options.velociraptor;
  const o = c.options.orc;
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/collectors" className="small">
            Collecteurs
          </Link>
          <h1>{c.name}</h1>
          <p>
            {toolLabel(c.tool)} pour {targetLabel(c)}
            {c.case_name && (
              <>
                {" "}
                — dossier <Link to={`/cases/${c.case_id}`}>{c.case_name}</Link>
              </>
            )}
          </p>
        </div>
        <div className="spacer row">
          {c.status === "ready" && can("collectors.write", c.case_id) && (
            <a className="btn primary" href={`/api/collectors/${c.id}/download`}>
              Télécharger
            </a>
          )}
          {can("collectors.write", c.case_id) && (
            <RowMenu
              label="Actions du collecteur"
              items={[
                c.tool === "velociraptor" && { label: "Export pour un serveur Velociraptor (ZIP)", href: `/api/collectors/${c.id}/velociraptor-export`, download: true },
                !busy(c.status) && { label: "Regénérer avec les versions actuelles", onSelect: () => act.run(() => api.post(`/collectors/${c.id}/rebuild`)).then(reload) },
                "separator",
                {
                  label: "Supprimer le collecteur…",
                  danger: true,
                  onSelect: () =>
                    confirm({
                      title: `Supprimer ${c.name} ?`,
                      text: "Le binaire et sa configuration sont effacés définitivement. Les collectes déjà importées restent dans leur dossier.",
                      action: "Supprimer le collecteur",
                      danger: true,
                    }, () => act.run(() => api.del(`/collectors/${c.id}`)).then((d) => d !== undefined && nav("/collectors"))),
                },
              ]}
            />
          )}
        </div>
      </div>
      <ErrorNote error={act.error} />
      {c.status === "failed" && (
        <div className="notice err">
          <b>La génération a échoué.</b>
          <pre style={{ marginTop: 6 }}>{c.error}</pre>
        </div>
      )}
      {c.outdated && (
        <div className="notice warn">
          Un outil ou une définition utilisé par ce collecteur a été mis à jour depuis sa génération. Regénérez-le pour embarquer les
          dernières versions.
        </div>
      )}
      {busy(c.status) && (
        <div className="notice">
          <Status s={c.status} /> La génération est en cours ; cette page se met à jour automatiquement.
        </div>
      )}

      <div className="grid-2">
        <section className="panel">
          <div className="panel-head">
            <h2>Binaire</h2>
            <span className="spacer">
              <Status s={c.status} />
            </span>
          </div>
          <div className="panel-body">
            <dl className="facts">
              <dt>Fichier</dt>
              <dd className="mono">{c.file_name || "—"}</dd>
              <dt>Taille</dt>
              <dd>{fmtSize(c.file_size)}</dd>
              <dt>SHA-256</dt>
              <dd className="mono small">{c.sha256 || "—"}</dd>
              <dt>Généré le</dt>
              <dd>{fmtDate(c.built_at)}</dd>
              <dt>Par</dt>
              <dd>{c.created_by}</dd>
            </dl>
          </div>
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Versions embarquées</h2>
          </div>
          <div className="panel-body row">
            {Object.keys(c.tool_versions).length === 0 && <span className="muted">Disponible après génération.</span>}
            {Object.entries(c.tool_versions).map(([k, ver]) => (
              <Seal key={k} k={k} v={ver} />
            ))}
          </div>
        </section>
      </div>

      {c.status === "ready" && (
        <section className="panel">
          <div className="panel-head">
            <h2>Exécution sur la machine cible</h2>
          </div>
          <div className="panel-body">
            <RunInstructions c={c} />
          </div>
        </section>
      )}

      <section className="panel">
        <div className="panel-head">
          <h2>Configuration</h2>
        </div>
        <div className="panel-body stack-s">
          {c.options.uac && (
            <dl className="facts">
              <dt>Profil UAC</dt>
              <dd className="mono">{c.options.uac.profile}</dd>
              <dt>Fichiers modifiés</dt>
              <dd>
                {c.options.uac.start_date || c.options.uac.end_date
                  ? `${c.options.uac.start_date ? `depuis le ${c.options.uac.start_date}` : ""} ${c.options.uac.end_date ? `jusqu'au ${c.options.uac.end_date}` : ""}`
                  : "sans filtre de date"}
              </dd>
              <dt>Empreintes des fichiers collectés</dt>
              <dd>{c.options.uac.hash_collected ? "oui" : "non"}</dd>
              <dt>Sortie</dt>
              <dd>{c.options.uac.password ? "zip chiffré" : "tar.gz"}</dd>
            </dl>
          )}
          {v && (
            <>
              <dl className="facts">
                <dt>Format des résultats</dt>
                <dd>{v.format.toUpperCase()}</dd>
                <dt>Compression</dt>
                <dd>niveau {v.compression_level}</dd>
                <dt>Limite CPU</dt>
                <dd>{v.cpu_limit ? `${v.cpu_limit} %` : "aucune"}</dd>
                <dt>Chiffrement</dt>
                <dd>
                  {v.encryption_key_id ? (
                    <Link to="/library?tab=keys">scellé par certificat</Link>
                  ) : v.password ? (
                    <span className="mono">{v.password}</span>
                  ) : (
                    "aucun"
                  )}
                </dd>
                {v.output_directory && (
                  <>
                    <dt>Dossier de sortie</dt>
                    <dd className="mono">{v.output_directory}</dd>
                  </>
                )}
                <dt>Nom de l'archive</dt>
                <dd className="mono">{v.filename_template}</dd>
              </dl>
              <h3 style={{ marginTop: 10 }}>Artefacts ({v.artifacts.length})</h3>
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {v.artifacts.map((a) => (
                  <li key={a.name}>
                    <span className="mono">{a.name}</span>
                    {a.params && Object.keys(a.params).length > 0 && (
                      <span className="muted small">
                        {" "}
                        {Object.entries(a.params)
                          .map(([k, x]) => `${k}=${x}`)
                          .join(", ")}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            </>
          )}
          {o && (
            <dl className="facts">
              <dt>Archives</dt>
              <dd>{o.archives?.length ? o.archives.join(", ") : "toutes"}</dd>
              <dt>Commandes exclues</dt>
              <dd>{o.exclude_commands?.length ? o.exclude_commands.join(", ") : "aucune"}</dd>
              <dt>Règles YARA</dt>
              <dd>{o.yara_mode === "library" ? `${o.yara_rule_ids.length} règle(s) de la bibliothèque` : "jeu par défaut de la configuration"}</dd>
            </dl>
          )}
        </div>
      </section>

      {c.log && (
        <section className="panel">
          <div className="panel-head">
            <h2>Journal de génération</h2>
          </div>
          <div className="panel-body">
            <div className="codebox">
              <pre>{c.log}</pre>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
