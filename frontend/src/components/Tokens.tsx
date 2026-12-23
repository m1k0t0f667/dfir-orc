import { useState } from "react";
import { api } from "../api";
import { ApiToken } from "../types";
import { Empty, ErrorNote, Modal, fmtAgo, fmtDate, useAction, useConfirm, useLoad } from "./ui";

/** A list of API tokens, with revocation. owner: show whose token it is. */
export function TokensTable({ tokens, owner, onRevoked }: { tokens: ApiToken[]; owner?: boolean; onRevoked: () => void }) {
  const confirm = useConfirm();
  const act = useAction();
  if (tokens.length === 0) return <Empty title="Aucun jeton d'API" />;
  return (
    <div className="table-wrap">
      <ErrorNote error={act.error} />
      <table>
        <thead>
          <tr>
            {owner && <th>Compte</th>}
            <th>Jeton</th>
            <th>Limité au rôle</th>
            <th>Expire</th>
            <th>Dernière utilisation</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {tokens.map((t) => (
            <tr key={t.id}>
              {owner && <td>{t.username}</td>}
              <td>
                <b>{t.name}</b>
                <div className="muted small mono">{t.prefix}…</div>
              </td>
              <td className="small">{t.role_label ?? <span className="muted">non : droits du compte</span>}</td>
              <td className="small">{t.expired ? <span className="badge err">Expiré</span> : fmtDate(t.expires_at)}</td>
              <td className="small">{t.last_used_at ? fmtAgo(t.last_used_at) : "jamais"}</td>
              <td className="nowrap">
                <button
                  className="small ghost danger"
                  disabled={act.busy}
                  onClick={() =>
                    confirm({ title: `Révoquer le jeton ${t.name} ?`, text: "Les clients qui l'utilisent perdront l'accès. Un jeton révoqué ne se rétablit pas.", action: "Révoquer", danger: true }, () => act.run(() => api.del(`/tokens/${t.id}`)).then(onRevoked))
                  }
                >
                  Révoquer
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const durations = [7, 30, 90, 180, 365];

/** The API tokens of the signed-in account: for the MCP client and scripts. */
export function TokensDialog({ onClose }: { onClose: () => void }) {
  const { data, error, reload } = useLoad(
    () => api.get<{ tokens: ApiToken[]; max_days: number; roles: { name: string; label: string }[] }>("/tokens"),
    [],
  );
  const [name, setName] = useState("");
  const [days, setDays] = useState(30);
  const [role, setRole] = useState("");
  const [made, setMade] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const act = useAction();
  const max = data?.max_days ?? 90;
  const choices = [...new Set([...durations.filter((d) => d <= max), max])].sort((a, b) => a - b);
  const create = () =>
    act.run(() => api.post<{ token: string }>("/tokens", { name, days: Math.min(days, max), role: role || undefined })).then((r) => {
      if (!r) return;
      setMade(r.token);
      setName("");
      reload();
    });
  return (
    <Modal title="Jetons d'API" wide onClose={onClose} footer={<button onClick={onClose}>Fermer</button>}>
      <div className="stack">
        <p className="muted small">
          Un jeton remplace le mot de passe pour le client MCP (<code>DFIRLAB_TOKEN</code>) et les scripts. Il agit avec vos droits, ou
          ceux d'un rôle plus restreint, jusqu'à son expiration ; il ne permet ni de créer d'autres jetons ni de changer de mot de passe.
        </p>
        {made && (
          <div className="panel stack-s" role="status">
            <b>Copiez ce jeton maintenant : il ne sera plus affiché.</b>
            <div className="row">
              <input readOnly className="mono" value={made} aria-label="Nouveau jeton" onFocus={(e) => e.target.select()} />
              <button
                onClick={() =>
                  navigator.clipboard
                    ?.writeText(made)
                    .then(() => setCopied(true))
                    .catch(() => undefined)
                }
              >
                {copied ? "Copié" : "Copier"}
              </button>
            </div>
          </div>
        )}
        <div className="row wrap">
          <label className="field">
            Nom
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="MCP, poste d'analyse" autoComplete="off" />
          </label>
          <label className="field">
            Validité
            <select value={Math.min(days, max)} onChange={(e) => setDays(Number(e.target.value))}>
              {choices.map((d) => (
                <option key={d} value={d}>
                  {d} jours
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            Limiter au rôle
            <select value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="">Non : droits du compte</option>
              {(data?.roles ?? []).map((r) => (
                <option key={r.name} value={r.name}>
                  {r.label}
                </option>
              ))}
            </select>
          </label>
          <button
            className="primary"
            disabled={act.busy || !name.trim()}
            onClick={() => {
              setCopied(false);
              create();
            }}
          >
            Créer le jeton
          </button>
        </div>
        <ErrorNote error={error || act.error} />
        {data && <TokensTable tokens={data.tokens} onRevoked={reload} />}
      </div>
    </Modal>
  );
}
