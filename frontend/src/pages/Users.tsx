import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { ErrorNote, Modal, fmtAgo, fmtDate, useAction, useLoad } from "../components/ui";
import { Role, User } from "../types";

const roles: { value: Role; label: string; text: string }[] = [
  { value: "viewer", label: "Lecteur", text: "consulte les résultats" },
  { value: "analyst", label: "Analyste", text: "crée des collecteurs, importe et analyse des collectes" },
  { value: "admin", label: "Administrateur", text: "gère aussi les utilisateurs et les sources" },
];

function UserDialog({ user, onClose, onDone }: { user?: User; onClose: () => void; onDone: () => void }) {
  const [username, setUsername] = useState(user?.username ?? "");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>(user?.role ?? "analyst");
  const act = useAction();
  const submit = () =>
    act
      .run(() =>
        user
          ? api.patch(`/users/${user.id}`, { role, password: password || undefined })
          : api.post("/users", { username, password, role }),
      )
      .then((r) => r !== undefined && onDone());
  return (
    <Modal
      title={user ? `Modifier ${user.username}` : "Nouvel utilisateur"}
      onClose={onClose}
      footer={
        <button className="primary" disabled={act.busy || (!user && (!username || password.length < 10))} onClick={submit}>
          {user ? "Enregistrer" : "Créer l'utilisateur"}
        </button>
      }
    >
      <div className="stack">
        {!user && (
          <label className="field">
            Nom d'utilisateur
            <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" />
          </label>
        )}
        <label className="field">
          {user ? "Nouveau mot de passe" : "Mot de passe"}
          <span className="hint">{user ? "laisser vide pour ne pas changer — " : ""}10 caractères minimum</span>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />
        </label>
        <div className="stack-s">
          <b>Rôle</b>
          {roles.map((r) => (
            <label key={r.value} className="check">
              <input type="radio" checked={role === r.value} onChange={() => setRole(r.value)} />
              <span>
                {r.label} <span className="muted">— {r.text}</span>
              </span>
            </label>
          ))}
        </div>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

export default function UsersPage() {
  const { user: me } = useAuth();
  const [editing, setEditing] = useState<User | "new" | null>(null);
  const [tab, setTab] = useState<"users" | "audit">("users");
  const { data, error, reload } = useLoad(() => api.get<User[]>("/users"), []);
  const audit = useLoad(
    () => api.get<{ id: number; username: string; action: string; target: string; details: any; created_at: string }[]>("/audit"),
    [tab],
  );
  const act = useAction();
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Utilisateurs</h1>
          <p>Comptes et journal d'audit des actions sensibles.</p>
        </div>
        <button className="primary spacer" onClick={() => setEditing("new")}>
          Nouvel utilisateur
        </button>
      </div>
      <div className="tabs">
        <button className={tab === "users" ? "on" : ""} onClick={() => setTab("users")}>
          Comptes
        </button>
        <button className={tab === "audit" ? "on" : ""} onClick={() => setTab("audit")}>
          Journal d'audit
        </button>
      </div>
      <ErrorNote error={error || act.error} />
      {tab === "users" ? (
        <section className="panel table-wrap">
          <table>
            <thead>
              <tr>
                <th>Utilisateur</th>
                <th>Rôle</th>
                <th>État</th>
                <th>Dernière connexion</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data?.map((u) => (
                <tr key={u.id}>
                  <td>
                    <b>{u.username}</b>
                    <div className="muted small">créé le {fmtDate(u.created_at)}</div>
                  </td>
                  <td>{roles.find((r) => r.value === u.role)?.label}</td>
                  <td>{u.disabled ? <span className="badge err">Désactivé</span> : <span className="badge ok">Actif</span>}</td>
                  <td className="small">{fmtAgo(u.last_login_at)}</td>
                  <td className="nowrap">
                    <button className="small" onClick={() => setEditing(u)}>
                      Modifier
                    </button>{" "}
                    {u.id !== me?.id && (
                      <>
                        <button className="small" onClick={() => act.run(() => api.patch(`/users/${u.id}`, { disabled: !u.disabled })).then(reload)}>
                          {u.disabled ? "Réactiver" : "Désactiver"}
                        </button>{" "}
                        <button
                          className="small ghost danger"
                          onClick={() => window.confirm(`Supprimer ${u.username} ?`) && act.run(() => api.del(`/users/${u.id}`)).then(reload)}
                        >
                          Supprimer
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : (
        <section className="panel table-wrap">
          <table>
            <thead>
              <tr>
                <th>Date</th>
                <th>Utilisateur</th>
                <th>Action</th>
                <th>Cible</th>
                <th>Détails</th>
              </tr>
            </thead>
            <tbody>
              {audit.data?.map((a) => (
                <tr key={a.id}>
                  <td className="small nowrap">{fmtDate(a.created_at)}</td>
                  <td>{a.username || "—"}</td>
                  <td className="mono small">{a.action}</td>
                  <td className="small">{a.target}</td>
                  <td className="mono small" style={{ maxWidth: 420, overflowWrap: "anywhere" }}>
                    {Object.keys(a.details ?? {}).length ? JSON.stringify(a.details) : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
      {editing && (
        <UserDialog
          user={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onDone={() => {
            setEditing(null);
            reload();
          }}
        />
      )}
    </div>
  );
}
