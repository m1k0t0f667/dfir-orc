import { useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { CaseSelect } from "../components/CaseSelect";
import { Empty, ErrorNote, Modal, Seal, osLabel, useAction, useLoad } from "../components/ui";
import { Artifact, Catalog, Collector, CollectorProfile, OrcProfile, SealingKey, Target, VeloOptions, YaraRule } from "../types";

type Tool = "velociraptor" | "orc" | "uac";

// Starting points; artefacts missing from the current catalogue are skipped.
const PRESETS: Record<string, { label: string; artifacts: string[] }[]> = {
  windows: [
    {
      label: "Triage Windows (SANS)",
      artifacts: [
        "Generic.Client.Info",
        "Windows.Triage.Targets",
        "Windows.System.Pslist",
        "Windows.Network.Netstat",
        "Windows.Sys.Users",
        "Windows.System.TaskScheduler",
        "Windows.System.Services",
      ],
    },
    { label: "Journaux d'événements", artifacts: ["Generic.Client.Info", "Windows.EventLogs.Evtx", "Windows.Triage.Targets"] },
    { label: "Mémoire vive (WinPmem)", artifacts: ["Generic.Client.Info", "Windows.Memory.Acquisition"] },
  ],
  linux: [
    {
      label: "Triage Linux",
      artifacts: [
        "Generic.Client.Info",
        "Linux.Sys.Users",
        "Linux.Sys.Pslist",
        "Linux.Network.Netstat",
        "Linux.Sys.Crontab",
        "Linux.Sys.BashHistory",
        "Linux.Syslog.SSHLogin",
        "Linux.Ssh.AuthorizedKeys",
        "Linux.Sys.LastUserLogin",
      ],
    },
  ],
  darwin: [
    {
      label: "Triage macOS",
      artifacts: [
        "Generic.Client.Info",
        "MacOS.Sys.Users",
        "MacOS.System.LaunchAgents",
        "MacOS.Sys.BashHistory",
        "MacOS.System.Plist",
        "MacOS.Applications.Chrome.History",
      ],
    },
  ],
};

interface Sel {
  name: string;
  params: Record<string, string>;
}

function ParamEditor({ art, sel, onChange }: { art: Artifact; sel: Sel; onChange: (p: Record<string, string>) => void }) {
  if (!art.params?.length) return <span className="muted small">Aucun paramètre.</span>;
  return (
    <div className="form-grid">
      {art.params.map((p) => {
        const val = sel.params[p.name];
        const set = (v: string) => {
          const next = { ...sel.params };
          if (v === "" || v === p.default) delete next[p.name];
          else next[p.name] = v;
          onChange(next);
        };
        return (
          <label key={p.name} className="field" title={p.description}>
            <span className="mono" style={{ fontWeight: 600 }}>
              {p.name}
            </span>
            {p.type === "bool" ? (
              <select value={val ?? p.default ?? ""} onChange={(e) => set(e.target.value)}>
                <option value="">(défaut)</option>
                <option value="Y">Oui</option>
                <option value="N">Non</option>
              </select>
            ) : p.choices?.length ? (
              <select value={val ?? p.default ?? ""} onChange={(e) => set(e.target.value)}>
                {p.choices.map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            ) : (
              <input value={val ?? ""} placeholder={p.default || "(vide)"} onChange={(e) => set(e.target.value)} />
            )}
            {p.description && <span className="hint">{p.description.slice(0, 140)}</span>}
          </label>
        );
      })}
    </div>
  );
}

function VeloBuilder({ os, setOS, arch, setArch, onSubmit, onSaveProfile, busy, initial }: {
  os: string;
  setOS: (s: string) => void;
  arch: string;
  setArch: (s: string) => void;
  onSubmit: (opts: object) => void;
  onSaveProfile: (opts: { velociraptor: VeloOptions }) => void;
  busy: boolean;
  initial?: VeloOptions;
}) {
  const cat = useLoad(() => api.get<{ catalog: Catalog; targets: Target[] }>("/velociraptor/catalog"), []);
  const [q, setQ] = useState("");
  const [showAll, setShowAll] = useState(false);
  const keys = useLoad(() => api.get<SealingKey[]>("/encryption-keys"), []);
  const [sel, setSel] = useState<Sel[]>(() => (initial?.artifacts ?? []).map((a) => ({ name: a.name, params: { ...(a.params ?? {}) } })));
  const [open, setOpen] = useState<string | null>(null);
  const [format, setFormat] = useState(initial?.format ?? "jsonl");
  const [level, setLevel] = useState(initial?.compression_level ?? 5);
  const [cpu, setCpu] = useState(initial?.cpu_limit ?? 0);
  const [encMode, setEncMode] = useState<"none" | "password" | "cert">(
    initial?.encryption_key_id ? "cert" : initial?.password ? "password" : "none",
  );
  const [password, setPassword] = useState(initial?.password ?? "");
  const [keyId, setKeyId] = useState<number>(initial?.encryption_key_id ?? 0);
  const [template, setTemplate] = useState(initial?.filename_template ?? "Collection-%Hostname%-%TIMESTAMP%");
  const [concurrency] = useState(initial?.concurrency ?? 2);
  const [progressTimeout] = useState(initial?.progress_timeout ?? 1800);
  const [timeout] = useState(initial?.timeout ?? 0);
  const [outputDir, setOutputDir] = useState(initial?.output_directory ?? "");

  const buildOpts = (): { velociraptor: VeloOptions } => ({
    velociraptor: {
      os,
      arch,
      artifacts: sel.map((s) => ({ name: s.name, params: s.params })),
      format,
      compression_level: level,
      concurrency,
      cpu_limit: cpu,
      progress_timeout: progressTimeout,
      timeout,
      password: encMode === "password" && password ? password : undefined,
      encryption_key_id: encMode === "cert" && keyId ? keyId : undefined,
      filename_template: template,
      output_directory: outputDir,
    },
  });
  const unknown = cat.data ? sel.filter((s) => !cat.data!.catalog.artifacts.some((a) => a.name === s.name)) : [];

  const arts = cat.data?.catalog.artifacts ?? [];
  const byName = useMemo(() => new Map(arts.map((a) => [a.name, a])), [arts]);
  const filtered = useMemo(() => {
    const t = q.trim().toLowerCase();
    return arts
      .filter((a) => showAll || a.os === os || a.os === "any")
      .filter((a) => !t || a.name.toLowerCase().includes(t) || a.description.toLowerCase().includes(t))
      .slice(0, 400);
  }, [arts, q, os, showAll]);

  const isSel = (n: string) => sel.some((s) => s.name === n);
  const toggle = (n: string) => setSel((cur) => (isSel(n) ? cur.filter((s) => s.name !== n) : [...cur, { name: n, params: {} }]));
  const applyPreset = (names: string[]) =>
    setSel((cur) => {
      const next = [...cur];
      names.forEach((n) => byName.has(n) && !next.some((s) => s.name === n) && next.push({ name: n, params: {} }));
      return next;
    });

  if (cat.error)
    return (
      <div className="notice warn">
        {cat.error}{" "}
        <Link to="/sources">Voir l'état des sources</Link>
      </div>
    );
  const targets = cat.data?.targets ?? [];
  const foreign = sel.filter((s) => {
    const a = byName.get(s.name);
    return a && a.os !== "any" && a.os !== os;
  });

  return (
    <div className="stack">
      <section className="panel">
        <div className="panel-head">
          <h2>Machine cible</h2>
          {cat.data && (
            <span className="spacer row small">
              <Seal k="velociraptor" v={cat.data.catalog.velociraptor_version} />
              <span className="muted">{arts.length} artefacts disponibles</span>
            </span>
          )}
        </div>
        <div className="panel-body row">
          <div className="segmented" role="group" aria-label="Système">
            {["windows", "linux", "darwin"].map((o) => (
              <button key={o} className={os === o ? "on" : ""} onClick={() => setOS(o)}>
                {osLabel[o]}
              </button>
            ))}
          </div>
          <div className="segmented" role="group" aria-label="Architecture">
            {targets
              .filter((t) => t.OS === os)
              .map((t) => (
                <button key={t.Arch} className={arch === t.Arch ? "on" : ""} onClick={() => setArch(t.Arch)}>
                  {t.Arch === "amd64" ? (os === "darwin" ? "Intel" : "x64") : os === "darwin" ? "Apple Silicon" : "ARM64"}
                </button>
              ))}
          </div>
        </div>
      </section>

      <div className="grid-2" style={{ alignItems: "start" }}>
        <section className="panel">
          <div className="panel-head">
            <h2>Catalogue d'artefacts</h2>
          </div>
          <div className="toolbar">
            <input className="grow" placeholder="Rechercher un artefact (nom, description)" value={q} onChange={(e) => setQ(e.target.value)} />
            <label className="check small">
              <input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} />
              Tous les OS
            </label>
          </div>
          <div className="toolbar">
            <span className="muted small">Points de départ :</span>
            {(PRESETS[os] ?? []).map((p) => (
              <button key={p.label} className="small" onClick={() => applyPreset(p.artifacts)}>
                {p.label}
              </button>
            ))}
          </div>
          <div className="artifact-list">
            {!cat.data && <div className="empty">Chargement du catalogue…</div>}
            {filtered.map((a) => (
              <label key={a.name} className="artifact-item">
                <input type="checkbox" checked={isSel(a.name)} onChange={() => toggle(a.name)} />
                <div style={{ minWidth: 0 }}>
                  <div className="row" style={{ gap: 6 }}>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {a.name}
                    </span>
                    {!a.built_in && <span className="badge">source externe</span>}
                  </div>
                  <div className="desc">{a.description}</div>
                </div>
              </label>
            ))}
            {cat.data && filtered.length === 0 && <Empty title="Aucun artefact ne correspond" />}
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2>Sélection ({sel.length})</h2>
            {sel.length > 0 && (
              <button className="small ghost spacer" onClick={() => setSel([])}>
                Tout retirer
              </button>
            )}
          </div>
          {sel.length === 0 ? (
            <Empty title="Aucun artefact sélectionné">Cochez des artefacts ou partez d'un point de départ.</Empty>
          ) : (
            <div>
              {sel.some((s) => s.name === "Windows.Memory.Acquisition") && (
                <div className="notice" style={{ margin: 12 }}>
                  Capture de la mémoire vive avec WinPmem (Windows x64) : prévoir dans le dossier de sortie autant d'espace libre que de
                  RAM, et laisser la compression sur <code>None</code>. Le délai de la collecte passe à 4 h. L'image est analysée par
                  Volatility à l'import.
                </div>
              )}
              {foreign.length > 0 && (
                <div className="notice warn" style={{ margin: 12 }}>
                  {foreign.length} artefact(s) ne ciblent pas {osLabel[os]} et ne produiront probablement rien.
                </div>
              )}
              {sel.map((s) => {
                const a = byName.get(s.name);
                const nParams = Object.keys(s.params).length;
                return (
                  <div key={s.name} className="tree-archive">
                    <div className="row" style={{ padding: "9px 14px" }}>
                      <span className="mono grow" style={{ fontWeight: 600, minWidth: 0, overflowWrap: "anywhere" }}>
                        {s.name}
                      </span>
                      {a?.params?.length ? (
                        <button className="small" onClick={() => setOpen(open === s.name ? null : s.name)}>
                          Paramètres{nParams ? ` (${nParams})` : ""}
                        </button>
                      ) : null}
                      <button className="small ghost" onClick={() => toggle(s.name)} aria-label={`Retirer ${s.name}`}>
                        Retirer
                      </button>
                    </div>
                    {open === s.name && a && (
                      <div style={{ padding: "0 14px 14px" }}>
                        <ParamEditor
                          art={a}
                          sel={s}
                          onChange={(p) => setSel((cur) => cur.map((x) => (x.name === s.name ? { ...x, params: p } : x)))}
                        />
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h2>Options de collecte</h2>
        </div>
        <div className="panel-body form-grid">
          <label className="field">
            Format des résultats
            <select value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="jsonl">JSONL (recommandé pour l'analyse)</option>
              <option value="csv">CSV</option>
            </select>
          </label>
          <label className="field">
            Niveau de compression <span className="hint">0 (rapide) à 9 (compact)</span>
            <input type="number" min={0} max={9} value={level} onChange={(e) => setLevel(Number(e.target.value))} />
          </label>
          <label className="field">
            Limite CPU <span className="hint">en %, 0 pour aucune limite</span>
            <input type="number" min={0} max={100} value={cpu} onChange={(e) => setCpu(Number(e.target.value))} />
          </label>
          <label className="field">
            Chiffrement de la collecte
            <select value={encMode} onChange={(e) => setEncMode(e.target.value as typeof encMode)}>
              <option value="none">Aucun</option>
              <option value="password">Mot de passe</option>
              <option value="cert">Scellé par certificat (X.509)</option>
            </select>
          </label>
          {encMode === "password" && (
            <label className="field">
              Mot de passe de l'archive
              <input value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="off" />
            </label>
          )}
          {encMode === "cert" && (
            <label className="field">
              Certificat <span className="hint">seul le détenteur de la clé privée pourra ouvrir la collecte</span>
              <select value={keyId} onChange={(e) => setKeyId(Number(e.target.value))}>
                <option value={0}>Choisir…</option>
                {keys.data?.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.name}
                  </option>
                ))}
              </select>
              {keys.data?.length === 0 && (
                <span className="hint">
                  Aucun certificat : <Link to="/library?tab=keys">en ajouter un</Link>
                </span>
              )}
            </label>
          )}
          <label className="field">
            Dossier de sortie sur la cible <span className="hint">vide : dossier courant</span>
            <input className="mono" value={outputDir} onChange={(e) => setOutputDir(e.target.value)} />
          </label>
          <label className="field">
            Nom de l'archive produite
            <input className="mono" value={template} onChange={(e) => setTemplate(e.target.value)} />
          </label>
        </div>
      </section>

      {unknown.length > 0 && (
        <div className="notice err">
          Artefacts absents du catalogue actuel : {unknown.map((u) => u.name).join(", ")}. Ajoutez-les dans{" "}
          <Link to="/library?tab=artifacts">Artefacts personnalisés</Link> ou retirez-les.
        </div>
      )}
      <div className="row">
        <span className="spacer" />
        <button disabled={busy || sel.length === 0} onClick={() => onSaveProfile(buildOpts())}>
          Enregistrer comme profil
        </button>
        <button
          className="primary"
          disabled={busy || sel.length === 0 || (encMode === "cert" && !keyId) || unknown.length > 0}
          onClick={() => onSubmit(buildOpts())}
        >
          Générer le collecteur
        </button>
      </div>
    </div>
  );
}

function OrcBuilder({ onSubmit, busy }: { onSubmit: (opts: object) => void; busy: boolean }) {
  const prof = useLoad(() => api.get<OrcProfile>("/orc/profile"), []);
  const rules = useLoad(() => api.get<YaraRule[]>("/yara-rules"), []);
  const [archives, setArchives] = useState<Set<string> | null>(null);
  const [excluded, setExcluded] = useState<Set<string>>(new Set());
  const [yaraMode, setYaraMode] = useState<"default" | "library">("default");
  const [yaraIds, setYaraIds] = useState<number[]>([]);
  const [iis, setIis] = useState(false);
  // Archive reading the IIS configuration on the server (ADR 0026): on by default.
  const [webConf, setWebConf] = useState(true);
  // Stock IIS_log sample (GetThis_Default): no size cap by default, optional
  // date interval applied to the log file names.
  const [iisUnlimited, setIisUnlimited] = useState(true);
  const [iisFrom, setIisFrom] = useState("");
  const [iisTo, setIisTo] = useState("");

  const p = prof.data;
  const all = p?.profile.archives ?? [];
  const enabled = archives ?? new Set(all.map((a) => a.keyword));
  const missing = new Set((p?.missing_tools ?? []).map((t) => t.toLowerCase()));

  if (prof.error)
    return (
      <div className="notice warn">
        {prof.error} <Link to="/sources">Voir l'état des sources</Link>
      </div>
    );
  if (!p) return <div className="empty">Chargement de la configuration ORC…</div>;

  const toggleArchive = (k: string) => {
    const next = new Set(enabled);
    next.has(k) ? next.delete(k) : next.add(k);
    setArchives(next);
  };
  const toggleCmd = (key: string) => {
    const next = new Set(excluded);
    next.has(key) ? next.delete(key) : next.add(key);
    setExcluded(next);
  };

  return (
    <div className="stack">
      <section className="panel">
        <div className="panel-head">
          <h2>Configuration DFIR-ORC</h2>
          <span className="spacer row">
            {Object.entries(p.versions).map(([k, v]) => (
              <Seal key={k} k={k} v={v} />
            ))}
          </span>
        </div>
        <div className="panel-body">
          <p style={{ margin: 0 }} className="muted">
            Les archives et commandes viennent de la source de configuration ORC active : quand elle est mise à jour, ce formulaire suit.
            Les commandes marquées optionnelles sont ignorées par ORC si elles échouent.
          </p>
          {missing.size > 0 && (
            <div className="notice warn" style={{ marginTop: 10 }}>
              Outils absents des sources : {p.missing_tools?.join(", ")}. Les commandes qui en dépendent seront retirées.
            </div>
          )}
        </div>
        <div>
          {all.map((a) => {
            const on = enabled.has(a.keyword);
            const cmds = a.commands.filter((c) => !c.internal);
            const kept = cmds.filter((c) => !excluded.has(`${a.keyword}/${c.keyword}`)).length;
            return (
              <div key={a.keyword} className="tree-archive">
                <label className="row check">
                  <input type="checkbox" checked={on} onChange={() => toggleArchive(a.keyword)} />
                  <b className="mono">{a.keyword}</b>
                  {a.optional && <span className="badge">optionnelle</span>}
                  <span className="muted small">
                    {kept}/{cmds.length} commandes
                  </span>
                </label>
                {on && (
                  <div className="tree-commands">
                    {cmds.map((c) => {
                      const key = `${a.keyword}/${c.keyword}`;
                      const lacks = c.tools?.some((t) => missing.has(t.toLowerCase()));
                      return (
                        <label key={key} className="check small" title={c.run}>
                          <input type="checkbox" checked={!excluded.has(key) && !lacks} disabled={lacks} onChange={() => toggleCmd(key)} />
                          <span className="mono">{c.keyword}</span>
                          {c.optional && <span className="muted">(opt.)</span>}
                          {c.systemtype && <span className="muted">{c.systemtype}</span>}
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Cibles complémentaires</h2>
        </div>
        <div className="panel-body stack-s">
          <label className="check">
            <input type="checkbox" checked={iis} onChange={(e) => setIis(e.target.checked)} />
            <span>
              <b>Serveur web IIS / Exchange / SharePoint</b>
              <div className="muted small">
                Ajoute à GetThis_Additional les pages et scripts des sites (.aspx, .ashx, .asmx… sous inetpub, Exchange HttpProxy et ClientAccess,
                SharePoint LAYOUTS), les fichiers ASP.NET compilés (Temporary ASP.NET Files), l'historique de configuration IIS (inetpub\history),
                la configuration inetsrv et machine.config, les journaux HTTPERR et les traces de requêtes en échec. À cocher pour une compromission de
                serveur web (web shell, module IIS, CVE Exchange ou SharePoint). Les web shells collectés peuvent déclencher l'antivirus du poste
                d'analyse.
              </div>
              {iis && !enabled.has("ORC_General") && (
                <div className="notice warn small" style={{ marginTop: 6 }}>
                  Ces cibles passent par la commande GetThis_Additional de l'archive ORC_General, qui n'est pas sélectionnée.
                </div>
              )}
              {iis && excluded.has("ORC_General/GetThis_Additional") && (
                <div className="notice warn small" style={{ marginTop: 6 }}>
                  La commande ORC_General/GetThis_Additional est décochée : les cibles IIS ne seront pas collectées.
                </div>
              )}
            </span>
          </label>
          <label className="check">
            <input type="checkbox" checked={webConf} onChange={(e) => setWebConf(e.target.checked)} />
            <span>
              <b>Lire la configuration IIS sur le serveur</b>
              <div className="muted small">
                Le collecteur lit applicationHost.config (configuration partagée comprise) et le registre de HTTP.sys sur le serveur, puis collecte
                les dossiers qu'ils déclarent : journaux de chaque site (y compris hors d'inetpub, aux formats IIS, NCSA, ANSI ou binaire), journaux
                FTP, HTTPERR, traces des requêtes en échec et pages des sites (web shells). Le rapport de lecture signale à l'analyse une
                journalisation coupée, envoyée vers ETW ou un dossier non collectable (partage réseau, ReFS). Sans effet sur un poste sans IIS.
                Ajoute l'outil dfirlab-webconf.exe, non signé, au collecteur.
              </div>
            </span>
          </label>
          <div className="stack-s">
            <b>Journaux IIS (u_ex*.log)</b>
            <label className="check">
              <input type="checkbox" checked={iisUnlimited} onChange={(e) => setIisUnlimited(e.target.checked)} />
              <span>
                Sans limite de taille
                <div className="muted small">
                  La configuration ORC plafonne ces journaux à 1,5 Go (échantillon IIS_log de GetThis_Default) : au-delà, ORC cesse d'en
                  collecter sans erreur. Décocher pour garder ce plafond.
                </div>
              </span>
            </label>
            <div className="row">
              <label className="field">
                Journaux du
                <input type="date" value={iisFrom} onChange={(e) => setIisFrom(e.target.value)} />
              </label>
              <label className="field">
                au
                <input type="date" value={iisTo} onChange={(e) => setIisTo(e.target.value)} />
              </label>
            </div>
            <div className="muted small">
              Optionnel, chaque borne peut rester vide. ORC ne sait pas filtrer par date : la sélection se fait sur la date écrite par IIS dans le
              nom du fichier (journées UTC, par fichier entier). Les fichiers mensuels et hebdomadaires qui chevauchent l'intervalle sont
              collectés en entier, de même que les fichiers découpés par taille (u_extendN.log), qui ne portent pas de date. Prévoir une marge
              d'un jour si les serveurs écrivent leurs journaux en heure locale.
            </div>
            {!!iisFrom && !!iisTo && iisTo < iisFrom && (
              <div className="notice warn small">La date de fin précède la date de début.</div>
            )}
            {(iisUnlimited || iisFrom || iisTo) && !enabled.has("ORC_General") && (
              <div className="notice warn small">Les journaux IIS passent par l'archive ORC_General, qui n'est pas sélectionnée.</div>
            )}
            {(iisUnlimited || iisFrom || iisTo) && enabled.has("ORC_General") && excluded.has("ORC_General/GetThis_Default") && (
              <div className="notice warn small">
                La commande ORC_General/GetThis_Default est décochée : les journaux IIS ne seront collectés que par
                GetThis_Default_system_noshadow si elle est gardée.
              </div>
            )}
          </div>
        </div>
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Règles YARA embarquées</h2>
        </div>
        <div className="panel-body stack-s">
          <label className="check">
            <input type="radio" checked={yaraMode === "default"} onChange={() => setYaraMode("default")} />
            Jeu de règles de la configuration ORC
          </label>
          <label className="check">
            <input type="radio" checked={yaraMode === "library"} onChange={() => setYaraMode("library")} />
            Règles choisies dans la bibliothèque YARA
          </label>
          {yaraMode === "library" && (
            <div className="stack-s" style={{ paddingLeft: 24 }}>
              {(rules.data ?? []).length === 0 && (
                <span className="muted">
                  La bibliothèque est vide. <Link to="/yara">Ajouter une règle</Link>
                </span>
              )}
              {rules.data?.map((r) => (
                <label key={r.id} className="check">
                  <input
                    type="checkbox"
                    checked={yaraIds.includes(r.id)}
                    onChange={() => setYaraIds((ids) => (ids.includes(r.id) ? ids.filter((x) => x !== r.id) : [...ids, r.id]))}
                  />
                  {r.name}
                </label>
              ))}
            </div>
          )}
        </div>
      </section>

      <div className="row">
        <span className="muted small">La capsule produite fonctionne sur Windows x86 et x64 (et ARM64 via l'émulation x64).</span>
        <span className="spacer" />
        <button
          className="primary"
          disabled={busy || enabled.size === 0 || (!!iisFrom && !!iisTo && iisTo < iisFrom)}
          onClick={() =>
            onSubmit({
              orc: {
                archives: archives ? [...enabled] : [],
                exclude_commands: [...excluded],
                yara_mode: yaraMode,
                yara_rule_ids: yaraMode === "library" ? yaraIds : [],
                iis_extended: iis,
                iis_logs_unlimited: iisUnlimited,
                iis_logs_from: iisFrom || undefined,
                iis_logs_to: iisTo || undefined,
                iis_webconf_off: webConf ? undefined : true,
              },
            })
          }
        >
          Générer le collecteur
        </button>
      </div>
    </div>
  );
}

interface UacInfo {
  version: string;
  profiles: { name: string; description: string; artifacts: number }[];
}

const uacProfileLabel: Record<string, string> = {
  ir_triage: "Triage de réponse à incident (recommandé)",
  full: "Collecte complète",
  offline_ir_triage: "Triage hors ligne (disque monté)",
  offline: "Hors ligne (disque monté)",
};

function UacBuilder({ onSubmit, busy }: { onSubmit: (opts: object) => void; busy: boolean }) {
  const info = useLoad(() => api.get<UacInfo>("/uac/profiles"), []);
  const [profile, setProfile] = useState("ir_triage");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [hash, setHash] = useState(false);
  const [password, setPassword] = useState("");
  const [memory, setMemory] = useState(false);
  if (!info.data) return <ErrorNote error={info.error} />;
  return (
    <div className="stack">
      <section className="panel">
        <div className="panel-head">
          <h2>UAC {info.data.version}</h2>
        </div>
        <div className="panel-body stack">
          <p className="muted small" style={{ margin: 0 }}>
            Collecteur en shell POSIX, sans installation : Linux (y compris anciens ou minimaux), macOS, ESXi, AIX, Solaris, FreeBSD, NetBSD,
            OpenBSD, NetScaler. Utile là où un binaire Velociraptor ne tourne pas. Les journaux, l'historique des commandes, le bodyfile et les
            empreintes des exécutables sont analysés à l'import.
          </p>
          <div className="stack-s">
            {info.data.profiles.map((p) => (
              <label key={p.name} className="check">
                <input type="radio" name="uac-profile" checked={profile === p.name} onChange={() => setProfile(p.name)} />
                <span>
                  <b>{uacProfileLabel[p.name] ?? p.name}</b> <span className="mono small muted">{p.name}</span>
                  <span className="muted small"> — {p.description} {p.artifacts} artefacts.</span>
                </span>
              </label>
            ))}
          </div>
          <div className="row">
            <label className="field">
              Fichiers modifiés depuis le
              <input type="date" value={start} onChange={(e) => setStart(e.target.value)} />
            </label>
            <label className="field">
              jusqu'au
              <input type="date" value={end} onChange={(e) => setEnd(e.target.value)} />
            </label>
          </div>
          <label className="check">
            <input type="checkbox" checked={hash} onChange={(e) => setHash(e.target.checked)} /> Calculer l'empreinte de chaque fichier collecté
          </label>
          <label className="check">
            <input type="checkbox" checked={memory} onChange={(e) => setMemory(e.target.checked)} /> Capturer aussi la mémoire vive (AVML,
            Linux x64)
            <span className="hint">
              image au format LiME, analysée par Volatility à l'import ; prévoir dans le dossier de sortie autant d'espace libre que de RAM
            </span>
          </label>
          <label className="field">
            Mot de passe de l'archive <span className="hint">facultatif : sortie zip chiffrée, la commande zip doit exister sur la machine</span>
            <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </label>
        </div>
      </section>
      <div className="row">
        <span className="muted small">Lancer en root ; le collecteur est une archive tar.gz à décompresser sur la machine.</span>
        <span className="spacer" />
        <button
          className="primary"
          disabled={busy || (!!start && !!end && end < start)}
          onClick={() =>
            onSubmit({ uac: { profile, start_date: start || undefined, end_date: end || undefined, hash_collected: hash, password: password || undefined, memory_dump: memory || undefined } })
          }
        >
          Générer le collecteur
        </button>
      </div>
    </div>
  );
}

export default function CollectorBuilder() {
  const [params] = useSearchParams();
  const nav = useNavigate();
  const [tool, setTool] = useState<Tool>("velociraptor");
  const [name, setName] = useState("");
  const [caseId, setCaseId] = useState(params.get("case_id") ?? "");
  const [os, setOS] = useState("windows");
  const [arch, setArch] = useState("amd64");
  const caseSelect = useRef<HTMLSelectElement>(null);
  const profiles = useLoad(() => api.get<CollectorProfile[]>("/collector-profiles"), []);
  const [profileId, setProfileId] = useState(params.get("profile") ?? "");
  const [saveOpts, setSaveOpts] = useState<{ velociraptor: VeloOptions } | null>(null);
  const [profileName, setProfileName] = useState("");
  const [profileDesc, setProfileDesc] = useState("");
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const act = useAction();
  const profile = profiles.data?.find((p) => String(p.id) === profileId);
  const pv = profile?.options.velociraptor;
  // Apply the profile's target once it is loaded.
  const [appliedProfile, setAppliedProfile] = useState("");
  if (profile && appliedProfile !== profileId) {
    setAppliedProfile(profileId);
    setTool(profile.tool);
    if (pv) {
      setOS(pv.os);
      setArch(pv.arch);
    }
    if (!name) setName(profile.name);
  }
  const saveProfile = () =>
    saveOpts &&
    act
      .run(() =>
        profile && profile.name === profileName
          ? api.put(`/collector-profiles/${profile.id}`, { name: profileName, description: profileDesc, tool: "velociraptor", options: saveOpts })
          : api.post<CollectorProfile>("/collector-profiles", { name: profileName, description: profileDesc, tool: "velociraptor", options: saveOpts }),
      )
      .then((r) => {
        if (r !== undefined) {
          setSaveOpts(null);
          setSavedMsg(`Profil « ${profileName} » enregistré.`);
          profiles.reload();
        }
      });

  const submit = (options: object) => {
    if (!caseId) {
      act.setError("Choisissez le dossier du collecteur.");
      caseSelect.current?.focus();
      return;
    }
    return act
      .run(() =>
        api.post<Collector>("/collectors", {
          name: name.trim() || `${tool}-${tool === "uac" ? "unix" : tool === "orc" ? "windows" : os}-${new Date().toISOString().slice(0, 10)}`,
          case_id: Number(caseId),
          tool,
          options,
        }),
      )
      .then((c) => c && nav(`/collectors/${c.id}`));
  };

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <Link to="/collectors" className="small">
            Collecteurs
          </Link>
          <h1>Créer un collecteur</h1>
          <p>Le binaire est généré avec les versions actuellement actives des outils et des définitions de collecte.</p>
        </div>
      </div>

      <section className="panel">
        <div className="panel-body form-grid">
          <div className="field">
            Outil
            <div className="segmented" role="group" aria-label="Outil">
              <button className={tool === "velociraptor" ? "on" : ""} onClick={() => setTool("velociraptor")}>
                Velociraptor — Windows, Linux, macOS
              </button>
              <button className={tool === "orc" ? "on" : ""} onClick={() => setTool("orc")}>
                DFIR-ORC — Windows
              </button>
              <button className={tool === "uac" ? "on" : ""} onClick={() => setTool("uac")}>
                UAC — Linux, macOS, ESXi, AIX, Solaris
              </button>
            </div>
          </div>
          <label className="field">
            Nom
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="ex. triage-poste-compta" />
          </label>
          <label className="field">
            Partir d'un profil
            <select
              value={profileId}
              onChange={(e) => {
                setProfileId(e.target.value);
                setAppliedProfile("");
              }}
            >
              <option value="">Aucun (vierge)</option>
              {profiles.data
                ?.filter((p) => p.tool === "velociraptor")
                .map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
            </select>
          </label>
          <CaseSelect
            perm="collectors.write"
            ref={caseSelect}
            value={caseId}
            onChange={(v) => {
              setCaseId(v);
              act.setError(null);
            }}
          />
        </div>
      </section>

      <ErrorNote error={act.error} />
      {savedMsg && <div className="notice ok">{savedMsg}</div>}
      {profile?.description && <div className="notice">{profile.description}</div>}
      {tool === "velociraptor" ? (
        <VeloBuilder
          key={`${profileId}-${profiles.data ? "l" : "w"}`}
          initial={pv}
          onSaveProfile={(o) => {
            setSaveOpts(o);
            setProfileName(profile?.name ?? name);
            setProfileDesc(profile?.description ?? "");
          }}
          os={os}
          setOS={(o) => {
            setOS(o);
            setArch("amd64");
          }}
          arch={arch}
          setArch={setArch}
          onSubmit={submit}
          busy={act.busy}
        />
      ) : tool === "orc" ? (
        <OrcBuilder onSubmit={submit} busy={act.busy} />
      ) : (
        <UacBuilder onSubmit={submit} busy={act.busy} />
      )}
      {saveOpts && (
        <Modal
          title="Enregistrer comme profil"
          onClose={() => setSaveOpts(null)}
          footer={
            <button className="primary" disabled={!profileName.trim() || act.busy} onClick={saveProfile}>
              {profile && profile.name === profileName ? "Mettre à jour le profil" : "Créer le profil"}
            </button>
          }
        >
          <div className="stack">
            <label className="field">
              Nom du profil <span className="hint">garder le nom d'un profil existant le met à jour</span>
              <input value={profileName} onChange={(e) => setProfileName(e.target.value)} />
            </label>
            <label className="field">
              Description
              <input value={profileDesc} onChange={(e) => setProfileDesc(e.target.value)} />
            </label>
            <span className="muted small">
              {saveOpts.velociraptor.artifacts.length} artefacts, cible par défaut {osLabel[saveOpts.velociraptor.os]} {saveOpts.velociraptor.arch}.
            </span>
          </div>
        </Modal>
      )}
    </div>
  );
}
