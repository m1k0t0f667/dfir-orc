import { useState } from "react";
import { api } from "../api";
import { useCan } from "../workspace";
import { RowMenu } from "../components/Menu";
import { ErrorNote, Modal, Seal, fmtAgo, fmtDate, fmtSize, shortVersion, useAction, useConfirm, useLoad } from "../components/ui";
import { Settings, Source, SourceVersion } from "../types";

const categoryInfo: Record<string, { title: string; text: string }> = {
  detection: {
    title: "Règles de détection",
    text: "Utilisées à chaque analyse. Une nouvelle version rend les résultats existants « à relancer ».",
  },
  collection: {
    title: "Définitions de collecte",
    text: "Artefacts Velociraptor, configuration et outils DFIR-ORC proposés dans le constructeur de collecteurs.",
  },
  tool: {
    title: "Moteurs et binaires",
    text: "Binaires exécutés par la plateforme pour générer les collecteurs et analyser les collectes.",
  },
};

const roleLabel: Record<string, string> = {
  "velociraptor-bin": "Binaire Velociraptor",
  "velociraptor-artifacts": "Artefacts Velociraptor",
  "orc-capsule": "Capsule DFIR-ORC",
  "orc-config": "Configuration DFIR-ORC",
  "orc-tools": "Outils embarqués ORC",
  "hayabusa-bin": "Moteur Hayabusa",
  "hayabusa-rules": "Règles Hayabusa",
  "chainsaw-bin": "Moteur Chainsaw",
  "chainsaw-rules": "Règles Chainsaw",
  "sigma-rules": "Règles Sigma",
  "yara-rules": "Règles YARA",
  uac: "Collecteur UAC",
  volatility: "Volatility 3 (mémoire)",
  "volatility-symbols": "Symboles Volatility",
};

function originOf(s: Source): string {
  const sp = s.spec;
  if (sp.type === "github-release") return `Release GitHub ${sp.repo}`;
  if (sp.type === "github-repo") return `Dépôt GitHub ${sp.repo}${sp.ref ? ` (${sp.ref})` : ""}${sp.subpaths?.length ? ` — ${sp.subpaths.join(", ")}` : ""}`;
  return sp.urls?.length === 1 ? sp.urls[0] : `${sp.urls?.length ?? 0} URL`;
}

function SettingsPanel() {
  const can = useCan();
  const { data, reload } = useLoad(() => api.get<Settings>("/settings"), []);
  const act = useAction();
  const [saved, setSaved] = useState(false);
  if (!data) return null;
  const save = (patch: Partial<Settings>) =>
    act.run(() => api.put<Settings>("/settings", { ...data, ...patch })).then((r) => {
      if (r) {
        setSaved(true);
        reload();
        setTimeout(() => setSaved(false), 2000);
      }
    });
  const admin = can("sources.manage");
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Mises à jour automatiques</h2>
        {saved && <span className="badge ok spacer">Enregistré</span>}
      </div>
      <div className="panel-body stack-s">
        <label className="check">
          <input type="checkbox" disabled={!admin} checked={data.auto_update} onChange={(e) => save({ auto_update: e.target.checked })} />
          Installer automatiquement les nouvelles versions des sources marquées « auto »
        </label>
        <div className="row">
          <span>Vérifier toutes les</span>
          <select
            disabled={!admin}
            value={data.update_interval_hours}
            onChange={(e) => save({ update_interval_hours: Number(e.target.value) })}
          >
            {[1, 6, 12, 24, 72, 168].map((h) => (
              <option key={h} value={h}>
                {h < 24 ? `${h} h` : h === 24 ? "24 h" : h === 72 ? "3 jours" : "semaine"}
              </option>
            ))}
          </select>
          <span className="muted small">dernier passage {fmtAgo(data.last_auto_update)}</span>
        </div>
        <label className="check">
          <input
            type="checkbox"
            disabled={!admin}
            checked={data.auto_reanalyze}
            onChange={(e) => save({ auto_reanalyze: e.target.checked })}
          />
          Relancer automatiquement les analyses de toutes les collectes quand des règles ou moteurs de détection changent
        </label>
        <ErrorNote error={act.error} />
      </div>
    </section>
  );
}

function VersionsDialog({ s, onClose, onChanged }: { s: Source; onClose: () => void; onChanged: () => void }) {
  const can = useCan();
  const { data } = useLoad(() => api.get<SourceVersion[]>(`/sources/${s.id}/versions`), [s.id]);
  const act = useAction();
  return (
    <Modal title={`Versions installées — ${s.name}`} onClose={onClose}>
      <div className="stack">
        <p className="muted" style={{ margin: 0 }}>
          Les 3 dernières versions sont conservées. Revenir à une version l'épingle pour que la mise à jour automatique ne la remplace pas.
        </p>
        <div className="table-wrap panel">
          <table>
            <thead>
              <tr>
                <th>Version</th>
                <th>Installée</th>
                <th className="num">Taille</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data?.map((v) => (
                <tr key={v.version}>
                  <td className="mono">{shortVersion(v.version)}</td>
                  <td className="small">{fmtDate(v.installed_at)}</td>
                  <td className="num small">{fmtSize(v.size)}</td>
                  <td>
                    {v.current ? (
                      <span className="badge ok">Active</span>
                    ) : (
                      can("sources.manage") && (
                        <button
                          className="small"
                          disabled={act.busy}
                          onClick={() => act.run(() => api.post(`/sources/${s.id}/activate`, { version: v.version })).then(onChanged)}
                        >
                          Revenir à cette version
                        </button>
                      )
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

function AddSourceDialog({ roles, onClose, onDone }: { roles: Record<string, string>; onClose: () => void; onDone: () => void }) {
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState("yara-rules");
  const [type, setType] = useState<"github-repo" | "github-release" | "http">("github-repo");
  const [repo, setRepo] = useState("");
  const [ref, setRef] = useState("");
  const [subpaths, setSubpaths] = useState("");
  const [assets, setAssets] = useState("");
  const [entry, setEntry] = useState("");
  const [urls, setUrls] = useState("");
  const act = useAction();
  const list = (s: string) =>
    s
      .split(/[\n,]/)
      .map((x) => x.trim())
      .filter(Boolean);
  const submit = () =>
    act
      .run(() =>
        api.post("/sources", {
          id,
          name: name || id,
          role,
          auto_update: true,
          spec: {
            type,
            repo: type !== "http" ? repo : undefined,
            ref: type === "github-repo" ? ref || undefined : undefined,
            subpaths: type === "github-repo" ? list(subpaths) : undefined,
            assets: type === "github-release" ? list(assets) : undefined,
            entry: entry || undefined,
            urls: type === "http" ? list(urls) : undefined,
          },
        }),
      )
      .then((r) => r !== undefined && onDone());
  return (
    <Modal
      title="Ajouter une source"
      onClose={onClose}
      footer={
        <button className="primary" disabled={act.busy || !id} onClick={submit}>
          Ajouter et installer
        </button>
      }
    >
      <div className="stack">
        <p className="muted" style={{ margin: 0 }}>
          Une source personnalisée est suivie comme les sources intégrées : vérification périodique, installation des nouvelles
          versions, rollback. Plusieurs sources peuvent partager un rôle (par exemple plusieurs dépôts de règles YARA ou Sigma).
        </p>
        <div className="form-grid">
          <label className="field">
            Identifiant
            <input className="mono" value={id} onChange={(e) => setId(e.target.value.toLowerCase())} placeholder="yara-interne" />
          </label>
          <label className="field">
            Nom affiché
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Règles YARA de l'équipe" />
          </label>
          <label className="field">
            Rôle
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              {Object.keys(roles).map((r) => (
                <option key={r} value={r}>
                  {roleLabel[r] ?? r}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Type
            <select value={type} onChange={(e) => setType(e.target.value as typeof type)}>
              <option value="github-repo">Dépôt GitHub (suit une branche)</option>
              <option value="github-release">Release GitHub (suit la dernière release)</option>
              <option value="http">URL HTTP(S) (zip, tar.gz ou fichier)</option>
            </select>
          </label>
        </div>
        {type !== "http" && (
          <div className="form-grid">
            <label className="field">
              Dépôt
              <input className="mono" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="organisation/depot" />
            </label>
            {type === "github-repo" ? (
              <>
                <label className="field">
                  Branche <span className="hint">défaut : branche principale</span>
                  <input className="mono" value={ref} onChange={(e) => setRef(e.target.value)} placeholder="main" />
                </label>
                <label className="field">
                  Sous-dossiers à garder <span className="hint">séparés par des virgules</span>
                  <input className="mono" value={subpaths} onChange={(e) => setSubpaths(e.target.value)} placeholder="rules, yara" />
                </label>
              </>
            ) : (
              <>
                <label className="field">
                  Fichiers de la release <span className="hint">{"{tag} {version} {goarch} {x64arch} {rustarch}"}</span>
                  <input className="mono" value={assets} onChange={(e) => setAssets(e.target.value)} placeholder="outil-{version}-linux-{goarch}.tar.gz" />
                </label>
                <label className="field">
                  Exécutable principal <span className="hint">motif du nom</span>
                  <input className="mono" value={entry} onChange={(e) => setEntry(e.target.value)} placeholder="outil" />
                </label>
              </>
            )}
          </div>
        )}
        {type === "http" && (
          <label className="field">
            URL(s) <span className="hint">une par ligne ; la version suit leurs en-têtes ETag / Last-Modified</span>
            <textarea style={{ minHeight: 90 }} value={urls} onChange={(e) => setUrls(e.target.value)} />
          </label>
        )}
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

function SourceRow({ s, reload }: { s: Source; reload: () => void }) {
  const confirm = useConfirm();
  const can = useCan();
  const admin = can("sources.manage");
  const act = useAction();
  const [versions, setVersions] = useState(false);
  const patch = (p: object) => act.run(() => api.patch(`/sources/${s.id}`, p)).then(reload);
  let state;
  if (!s.enabled) state = <span className="badge">Désactivée</span>;
  else if (s.updating) state = <span className="badge busy">Mise à jour…</span>;
  else if (!s.current_version) state = <span className="badge warn">Non installée</span>;
  else if (s.last_error) state = <span className="badge err">Erreur</span>;
  else if (s.pinned_version) state = <span className="badge">Épinglée</span>;
  else if (s.update_available) state = <span className="badge warn">Mise à jour disponible</span>;
  else state = <span className="badge ok">À jour</span>;
  return (
    <tr style={{ opacity: s.enabled ? 1 : 0.6 }}>
      <td>
        <b>{s.name}</b>
        {!s.builtin && <span className="badge" style={{ marginLeft: 6 }}>personnalisée</span>}
        <div className="small muted">{roleLabel[s.role] ?? s.role}</div>
        <div className="small muted" style={{ overflowWrap: "anywhere" }}>
          {originOf(s)}
        </div>
        {s.last_error && (
          <div className="small" style={{ color: "var(--err)", overflowWrap: "anywhere" }}>
            {s.last_error.split("\n")[0]}
          </div>
        )}
      </td>
      <td>
        <div className="stack-s" style={{ alignItems: "flex-start" }}>
          {s.current_version ? <Seal k="active" v={s.current_version} /> : <span className="muted">—</span>}
          {s.update_available && !s.pinned_version && <Seal k="dispo" v={s.latest_version} stale />}
          {s.pinned_version && <span className="small muted">épinglée sur {shortVersion(s.pinned_version)}</span>}
        </div>
      </td>
      <td>{state}</td>
      <td className="small nowrap col-wide">
        {fmtAgo(s.last_updated_at)}
        <div className="muted">vérifiée {fmtAgo(s.last_checked_at)}</div>
      </td>
      <td>
        <input
          type="checkbox"
          aria-label={`Mettre à jour ${s.name} automatiquement`}
          title="Inclure dans la mise à jour automatique"
          disabled={!admin || !s.enabled}
          checked={s.auto_update}
          onChange={(e) => patch({ auto_update: e.target.checked })}
        />
      </td>
      <td className="row-actions">
        {admin && s.enabled && (
          <button className="small" disabled={act.busy || s.updating} onClick={() => act.run(() => api.post(`/sources/${s.id}/update`)).then(reload)}>
            Mettre à jour
          </button>
        )}
        <RowMenu
          label={`Actions de ${s.name}`}
          items={[
            { label: "Versions installées…", onSelect: () => setVersions(true) },
            admin && !!s.pinned_version && { label: "Désépingler", onSelect: () => patch({ pinned_version: "" }) },
            admin && { label: s.enabled ? "Désactiver" : "Activer", onSelect: () => patch({ enabled: !s.enabled }) },
            "separator",
            admin &&
              !s.builtin && {
                label: "Supprimer…",
                danger: true,
                onSelect: () =>
                  confirm({
                    title: `Supprimer la source ${s.name} ?`,
                    text: "Ses fichiers et toutes ses versions installées sont effacés.",
                    action: "Supprimer la source",
                    danger: true,
                  }, () => act.run(() => api.del(`/sources/${s.id}`)).then(reload)),
              },
          ]}
        />
        {act.error && <div className="small" style={{ color: "var(--err)" }}>{act.error}</div>}
        {versions && (
        <VersionsDialog
          s={s}
          onClose={() => setVersions(false)}
          onChanged={() => {
            setVersions(false);
            reload();
          }}
        />
        )}
      </td>
    </tr>
  );
}

export default function SourcesPage() {
  const can = useCan();
  const [adding, setAdding] = useState(false);
  const act = useAction();
  const { data, error, reload } = useLoad(() => api.get<{ sources: Source[]; roles: Record<string, string> }>("/sources"), [], {
    pollMs: 4000,
  });
  const sources = data?.sources ?? [];
  return (
    <div className="stack sources">
      <div className="page-head">
        <div>
          <h1 className="sr-only">Sources et mises à jour</h1>
          <p>
            Binaires, règles et définitions, versionnés. Une nouvelle version sert dès la prochaine génération ou analyse, sans redémarrage.
          </p>
        </div>
        {can("sources.manage") && (
          <div className="spacer row">
            <button disabled={act.busy} onClick={() => act.run(() => api.post("/sources-actions/check-all")).then(reload)}>
              Vérifier les versions
            </button>
            <button disabled={act.busy} onClick={() => act.run(() => api.post("/sources-actions/update-all")).then(reload)}>
              Tout mettre à jour
            </button>
            <button className="primary" onClick={() => setAdding(true)}>
              Ajouter une source
            </button>
          </div>
        )}
      </div>
      <ErrorNote error={error || act.error} />
      <SettingsPanel />
      {(["detection", "collection", "tool"] as const).map((cat) => {
        const list = sources.filter((s) => s.category === cat);
        if (!list.length) return null;
        return (
          <section key={cat} className="panel">
            <div className="panel-head">
              <div>
                <h2>{categoryInfo[cat].title}</h2>
                <div className="muted small">{categoryInfo[cat].text}</div>
              </div>
            </div>
            <div className="table-wrap">
              <table>
                {/* The same columns in the three tables: they read as one list. */}
                <colgroup>
                  <col />
                  <col className="col-version" />
                  <col className="col-state" />
                  <col className="col-wide col-installed" />
                  <col className="col-auto" />
                  <col className="col-actions" />
                </colgroup>
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Version</th>
                    <th>État</th>
                    <th className="col-wide">Installée</th>
                    <th>Auto</th>
                    <th>
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((s) => (
                    <SourceRow key={s.id} s={s} reload={reload} />
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        );
      })}
      {adding && data && (
        <AddSourceDialog
          roles={data.roles}
          onClose={() => setAdding(false)}
          onDone={() => {
            setAdding(false);
            reload();
          }}
        />
      )}
    </div>
  );
}
