import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { useCan } from "../workspace";
import { RowMenu } from "../components/Menu";
import { Empty, ErrorNote, Modal, SevBadge, fmtDate, iocTypeLabel, sevLabel, useAction, useConfirm, useLoad } from "../components/ui";
import { IOC_TYPES, Ioc, SEVERITIES } from "../types";

/** IOC library (ADR 0011): a case's IOCs plus the global ones, or all. */
export function IocPanel({ caseId, onPivot }: { caseId?: number; onPivot?: (value: string, type: string) => void }) {
  const confirm = useConfirm();
  const can = useCan();
  const { user } = useAuth();
  const [adding, setAdding] = useState(false);
  const [filter, setFilter] = useState("");
  const { data, error, reload } = useLoad(() => api.get<Ioc[]>("/iocs", { case_id: caseId }), [caseId]);
  const act = useAction();
  // An IOC of a case follows the role in that case; a global one, the platform.
  const canEdit = (i: Ioc) => (i.case_id !== null ? can("iocs.write", i.case_id) : can("global.write"));
  const shown = (data ?? []).filter(
    (i) => !filter || i.value.toLowerCase().includes(filter.toLowerCase()) || i.description.toLowerCase().includes(filter.toLowerCase()),
  );
  const matched = (data ?? []).filter((i) => i.matches > 0).length;
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Indicateurs de compromission</h2>
        <span className="muted small">
          {data?.length ?? 0} IOC, {matched} trouvés
        </span>
        <div className="row spacer">
          {(caseId ? can("iocs.write", caseId) : can("global.write") || can("iocs.write", "any")) && (
            <button
              className="small"
              disabled={act.busy}
              title="Relance la recherche de tous les IOC sur les collectes"
              onClick={() =>
                act.run(() => api.post<{ collections: number }>("/iocs/hunt", { case_id: caseId ?? null })).then(reload)
              }
            >
              Relancer la chasse
            </button>
          )}
          {(caseId ? can("iocs.write", caseId) : can("global.write") || can("iocs.write", "any")) && (
            <button className="primary small" onClick={() => setAdding(true)}>
              Ajouter des IOC
            </button>
          )}
        </div>
      </div>
      <div className="panel-body stack-s">
        <p className="muted small">
          Chaque IOC est cherché dans la timeline et les détections de {caseId ? "toutes les collectes du dossier" : "toutes les collectes"}, puis dans
          chaque nouvelle collecte, automatiquement. Les correspondances apparaissent comme des détections du moteur « IOC ».
          {!can("global.write") && user && " Les IOC globaux (tous dossiers) sont réservés aux administrateurs."}
        </p>
        <input placeholder="Filtrer les IOC" value={filter} onChange={(e) => setFilter(e.target.value)} />
        <ErrorNote error={error ?? act.error} />
      </div>
      {data && data.length === 0 ? (
        <Empty title="Aucun IOC">Ajoutez des IP, domaines, hashes, URL ou chemins : ils seront cherchés partout.</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Type</th>
                <th>Valeur</th>
                <th>Sévérité</th>
                <th>Portée</th>
                <th className="num">Correspondances</th>
                <th>Dernière vue</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {shown.map((i) => (
                <tr key={i.id} style={i.enabled ? undefined : { opacity: 0.55 }}>
                  <td>{iocTypeLabel[i.type] ?? i.type}</td>
                  <td>
                    <span className="mono" style={{ overflowWrap: "anywhere" }}>
                      {i.value}
                    </span>
                    {i.description && <div className="muted small">{i.description}</div>}
                    {i.source && <div className="muted small">Source : {i.source}</div>}
                  </td>
                  <td>
                    <SevBadge s={i.severity} />
                  </td>
                  <td>{i.case_id ? caseId ? "Dossier" : <Link to={`/cases/${i.case_id}`}>{i.case_name}</Link> : <span className="badge warn">Plateforme</span>}</td>
                  <td className="num">
                    {i.matches > 0 ? (
                      <b>
                        {i.matches.toLocaleString("fr-FR")}
                        <div className="muted small">{i.hosts} machine(s)</div>
                      </b>
                    ) : (
                      <span className="muted">0</span>
                    )}
                  </td>
                  <td className="nowrap small">{fmtDate(i.last_seen)}</td>
                  <td className="row-actions">
                    {onPivot && (
                      <button className="small ghost" onClick={() => onPivot(i.value, i.type)}>
                        Pivot
                      </button>
                    )}
                    {canEdit(i) && (
                      <>
                        <button
                          className="small"
                          disabled={act.busy}
                          onClick={() => act.run(() => api.patch(`/iocs/${i.id}`, { enabled: !i.enabled })).then(reload)}
                        >
                          {i.enabled ? "Désactiver" : "Activer"}
                        </button>
                        <RowMenu
                          label={`Actions de ${i.value}`}
                          items={[
                            {
                              label: "Supprimer…",
                              danger: true,
                              onSelect: () =>
                                confirm({
                                  title: "Supprimer cet IOC ?",
                                  text: (
                                    <>
                                      <span className="mono">{i.value}</span>
                                      {"\n"}Ses correspondances disparaîtront à la prochaine chasse.
                                    </>
                                  ),
                                  action: "Supprimer l'IOC",
                                  danger: true,
                                }, () => act.run(() => api.del(`/iocs/${i.id}`)).then(reload)),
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
        <IocDialog
          caseId={caseId}
          onClose={() => setAdding(false)}
          onDone={() => {
            setAdding(false);
            reload();
          }}
        />
      )}
    </section>
  );
}

function IocDialog({ caseId, onClose, onDone }: { caseId?: number; onClose: () => void; onDone: () => void }) {
  const can = useCan();
  const [mode, setMode] = useState<"one" | "bulk">("one");
  const [type, setType] = useState("auto");
  const [value, setValue] = useState("");
  const [description, setDescription] = useState("");
  const [text, setText] = useState("");
  const [severity, setSeverity] = useState("high");
  const [source, setSource] = useState("");
  const [global, setGlobal] = useState(!caseId);
  const [result, setResult] = useState<{
    format: string;
    added: number;
    existing: number;
    errors: { line?: number; ref?: string; value: string; error: string }[];
    skipped: Record<string, number>;
  } | null>(null);
  const act = useAction();
  const scope = global ? null : caseId ?? null;
  const submit = () =>
    mode === "one"
      ? act.run(() => api.post("/iocs", { case_id: scope, type, value, description, severity, source })).then((r) => r !== undefined && onDone())
      : act
          .run(() => api.post<typeof result>("/iocs/import", { case_id: scope, text, severity, source }))
          .then((r) => {
            if (!r) return;
            if (r.errors.length === 0 && Object.keys(r.skipped ?? {}).length === 0) onDone();
            else setResult(r);
          });
  return (
    <Modal
      title="Ajouter des IOC"
      onClose={result ? onDone : onClose}
      wide
      footer={
        result ? (
          <button onClick={onDone}>Fermer</button>
        ) : (
          <button
            className="primary"
            disabled={act.busy || (mode === "one" ? !value.trim() : !text.trim()) || (global && !can("global.write"))}
            onClick={submit}
          >
            {mode === "one" ? "Ajouter et chasser" : "Importer et chasser"}
          </button>
        )
      }
    >
      {result ? (
        <div className="stack">
          <div className="notice ok">
            {result.format !== "text" && `Document ${result.format.toUpperCase()} : `}
            {result.added} IOC ajoutés, {result.existing} déjà présents.
          </div>
          {Object.keys(result.skipped ?? {}).length > 0 && (
            <div className="notice">
              Types non pris en charge, ignorés :{" "}
              {Object.entries(result.skipped)
                .map(([t, n]) => `${t} (${n})`)
                .join(", ")}
            </div>
          )}
          {result.errors.length > 0 && (
            <div className="notice err">
              {result.errors.length} entrée(s) rejetée(s) :
              <ul>
                {result.errors.slice(0, 50).map((e, i) => (
                  <li key={i}>
                    {e.ref ?? (e.line ? `ligne ${e.line}` : "")} {e.value && <span className="mono">{e.value}</span>} — {e.error}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      ) : (
        <div className="stack">
          <div className="segmented">
            <button className={mode === "one" ? "on" : ""} onClick={() => setMode("one")}>
              Un IOC
            </button>
            <button className={mode === "bulk" ? "on" : ""} onClick={() => setMode("bulk")}>
              Liste, CSV, MISP ou STIX
            </button>
          </div>
          {mode === "one" ? (
            <>
              <div className="row">
                <label className="field">
                  Type
                  <select value={type} onChange={(e) => setType(e.target.value)}>
                    <option value="auto">Deviner</option>
                    {IOC_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {iocTypeLabel[t]}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field grow">
                  Valeur
                  <input autoFocus className="mono" value={value} onChange={(e) => setValue(e.target.value)} placeholder="203.0.113.66, evil[.]example.com, WKS-042, HKLM\Software\…, hash…" />
                </label>
              </div>
              <label className="field">
                Description
                <input value={description} onChange={(e) => setDescription(e.target.value)} />
              </label>
            </>
          ) : (
            <>
              <label className="field">
                Une valeur par ligne, ou CSV « type,valeur,description » (types : ip, domain, hostname, url, hash, filename, path, registry,
                user ou user_account, string). Les valeurs « défanguées » (hxxp, [.]) sont acceptées ; le type est deviné
                quand il manque. Un événement MISP ou un bundle STIX 2.x (JSON) est aussi accepté, collé ou chargé depuis un fichier.
                <textarea
                  className="mono"
                  style={{ minHeight: 200 }}
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                  placeholder={"203.0.113.66\nevil[.]example.com\nhash,d41d8cd98f00b204e9800998ecf8427e,dropper\npath,/var/www/html/93/model/x.php,webshell\nhostname,WKS-042,poste patient zéro\nregistry,HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\updater,persistance\nuser_account,svc_backup,compte compromis"}
                />
              </label>
              <label className="field">
                Charger un fichier (liste, CSV, MISP ou STIX)
                <input
                  type="file"
                  accept=".json,.txt,.csv,application/json,text/plain,text/csv"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) f.text().then(setText);
                  }}
                />
              </label>
            </>
          )}
          <div className="row">
            <label className="field">
              Sévérité des correspondances
              <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {sevLabel[s]}
                  </option>
                ))}
              </select>
            </label>
            <label className="field grow">
              Source
              <input value={source} onChange={(e) => setSource(e.target.value)} placeholder="ex. CERT-FR, analyse s92" />
            </label>
          </div>
          {caseId ? (
            <label className="check">
              <input type="checkbox" checked={global} disabled={!can("global.write")} onChange={(e) => setGlobal(e.target.checked)} />
              Chercher sur toute la plateforme (tous les dossiers){!can("global.write") && " — réservé aux administrateurs"}
            </label>
          ) : (
            !can("global.write") && <div className="notice warn small">Hors dossier, un IOC est global : réservé aux administrateurs.</div>
          )}
          <ErrorNote error={act.error} />
        </div>
      )}
    </Modal>
  );
}

export default function IocsPage() {
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="sr-only">IOC</h1>
          <p>Tous les indicateurs, globaux et par dossier. Les IOC propres à un dossier se gèrent aussi depuis son onglet « IOC ».</p>
        </div>
      </div>
      <IocPanel />
    </div>
  );
}
