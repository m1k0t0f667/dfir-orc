import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Member } from "../types";
import { ErrorNote, Modal, fmtDate, useAction, useConfirm, useLoad } from "./ui";

interface MembersData {
  members: Member[];
  /** Roles the user may give in this case; empty when they do not manage the members. */
  roles: { name: string; label: string; description: string }[];
}

/** Members of a case (ADR 0021, step 3): the role in the case gives the rights in it. */
export function MembersDialog({ caseId, onClose, onLeft }: { caseId: number; onClose: () => void; onLeft: () => void }) {
  const confirm = useConfirm();
  const { user: me } = useAuth();
  const { data, error, reload } = useLoad(() => api.get<MembersData>(`/cases/${caseId}/members`), [caseId]);
  const manage = !!data?.roles.length;
  const people = useLoad(() => (manage ? api.get<{ id: number; username: string }[]>("/users/directory") : Promise.resolve([])), [manage]);
  const [userId, setUserId] = useState("");
  const [role, setRole] = useState("");
  const act = useAction();
  const base = `/cases/${caseId}/members`;
  const others = people.data?.filter((p) => !data?.members.some((m) => m.user_id === p.id)) ?? [];
  const known = (name: string) => data?.roles.some((r) => r.name === name);
  const add = () =>
    act.run(() => api.post(base, { user_id: Number(userId), role: role || data?.roles[0]?.name })).then((r) => {
      if (r === undefined) return;
      setUserId("");
      reload();
    });
  return (
    <Modal wide title="Membres du dossier" onClose={onClose}>
      <div className="stack">
        <p className="muted small">
          Seuls les membres voient le dossier. Les droits de chacun dans le dossier viennent de son rôle ici, pas de son rôle sur la plateforme.
          Les ajouts, changements et retraits sont inscrits dans le journal du dossier.
        </p>
        <ErrorNote error={error || people.error || act.error} />
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Compte</th>
                <th>Rôle dans le dossier</th>
                <th>Ajouté</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data?.members.map((m) => (
                <tr key={m.user_id}>
                  <td>
                    <b>{m.username}</b> {m.user_id === me?.id && <span className="muted small">(vous)</span>}{" "}
                    {m.disabled && <span className="badge err">Désactivé</span>}
                  </td>
                  <td>
                    {manage && m.user_id !== me?.id && known(m.role) ? (
                      <select
                        aria-label={`Rôle de ${m.username}`}
                        value={m.role}
                        disabled={act.busy}
                        onChange={(e) => act.run(() => api.patch(`${base}/${m.user_id}`, { role: e.target.value })).then(reload)}
                      >
                        {data.roles.map((r) => (
                          <option key={r.name} value={r.name}>
                            {r.label}
                          </option>
                        ))}
                      </select>
                    ) : (
                      m.role_label
                    )}
                  </td>
                  <td className="small nowrap">
                    {fmtDate(m.added_at)}
                    {m.added_by && <div className="muted">par {m.added_by}</div>}
                  </td>
                  <td className="nowrap">
                    {m.user_id === me?.id ? (
                      <button
                        className="small ghost danger"
                        disabled={act.busy}
                        onClick={() =>
                          confirm({ title: "Quitter ce dossier ?", text: "Vous ne le verrez plus, sauf si un membre vous rajoute.", action: "Quitter le dossier", danger: true }, () => act.run(() => api.del(`${base}/${m.user_id}`)).then((r) => r !== undefined && onLeft()))
                        }
                      >
                        Quitter
                      </button>
                    ) : (
                      manage &&
                      known(m.role) && (
                        <button
                          className="small ghost danger"
                          disabled={act.busy}
                          onClick={() =>
                            confirm({ title: `Retirer ${m.username} du dossier ?`, text: "Ce compte ne verra plus le dossier, sauf si un membre le rajoute.", action: "Retirer", danger: true }, () => act.run(() => api.del(`${base}/${m.user_id}`)).then(reload))
                          }
                        >
                          Retirer
                        </button>
                      )
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {manage && (
          <div className="row">
            <label className="field grow">
              Ajouter un compte
              <select value={userId} onChange={(e) => setUserId(e.target.value)}>
                <option value="" disabled>
                  {others.length ? "Choisir un compte" : "Tous les comptes sont membres"}
                </option>
                {others.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.username}
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              Rôle
              <select value={role || data.roles[0]?.name} onChange={(e) => setRole(e.target.value)}>
                {data.roles.map((r) => (
                  <option key={r.name} value={r.name} title={r.description}>
                    {r.label}
                  </option>
                ))}
              </select>
            </label>
            <button className="primary" disabled={act.busy || !userId} onClick={add}>
              Ajouter
            </button>
          </div>
        )}
      </div>
    </Modal>
  );
}
