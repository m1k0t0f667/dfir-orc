import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { AuditTable } from "../components/AuditTable";
import { Empty, ErrorNote, Modal, fmtAgo, fmtDate, useAction, useLoad } from "../components/ui";
import { Perm, PermissionDef, RoleDef, User } from "../types";

const roleSummary = (r: RoleDef) =>
  r.description || (r.all_permissions ? "toutes les permissions" : `${r.permissions.length} permission(s)`);

function UserDialog({ user, roles, onClose, onDone }: { user?: User; roles: RoleDef[]; onClose: () => void; onDone: () => void }) {
  const { user: me } = useAuth();
  const [username, setUsername] = useState(user?.username ?? "");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState(user?.role ?? "analyst");
  const act = useAction();
  const self = user?.id === me?.id;
  const submit = () =>
    act
      .run(() =>
        user
          ? api.patch(`/users/${user.id}`, { role: self ? undefined : role, password: password || undefined })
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
          <b>Rôle sur la plateforme</b>
          <span className="muted small">Les droits dans un dossier viennent du rôle de membre donné dans ce dossier.</span>
          {self && <span className="muted small">Vous ne pouvez pas changer votre propre rôle.</span>}
          {roles.map((r) => (
            <label key={r.name} className="check">
              <input type="radio" disabled={self} checked={role === r.name} onChange={() => setRole(r.name)} />
              <span>
                {r.label} <span className="muted">— {roleSummary(r)}</span>
              </span>
            </label>
          ))}
        </div>
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

const scopes: { id: PermissionDef["scope"]; label: string; text: string }[] = [
  {
    id: "case",
    label: "Dans les dossiers",
    text: "Elles valent dans un dossier pour les membres qui y ont ce rôle (menu « … » du dossier, Membres). Attribué à un compte, le rôle ne donne que ses permissions de plateforme.",
  },
  { id: "platform", label: "Sur la plateforme", text: "" },
];

function RoleDialog({
  role,
  copy,
  catalog,
  onClose,
  onDone,
}: {
  role?: RoleDef;
  copy?: RoleDef;
  catalog: PermissionDef[];
  onClose: () => void;
  onDone: () => void;
}) {
  const from = role ?? copy;
  const [label, setLabel] = useState(role?.label ?? (copy ? `${copy.label} (copie)` : ""));
  const [description, setDescription] = useState(from?.description ?? "");
  const [perms, setPerms] = useState<Set<Perm>>(new Set(from?.permissions ?? []));
  const act = useAction();
  const toggle = (p: Perm) =>
    setPerms((s) => {
      const n = new Set(s);
      if (n.has(p)) n.delete(p);
      else n.add(p);
      return n;
    });
  const body = { label, description, permissions: [...perms] };
  const submit = () =>
    act.run(() => (role ? api.patch(`/roles/${role.name}`, body) : api.post("/roles", body))).then((r) => r !== undefined && onDone());
  return (
    <Modal
      wide
      title={role ? `Modifier le rôle ${role.label}` : "Nouveau rôle"}
      onClose={onClose}
      footer={
        <button className="primary" disabled={act.busy || label.trim().length < 2} onClick={submit}>
          {role ? "Enregistrer" : "Créer le rôle"}
        </button>
      }
    >
      <div className="stack">
        <label className="field">
          Nom
          <input value={label} onChange={(e) => setLabel(e.target.value)} autoComplete="off" />
        </label>
        <label className="field">
          Description
          <span className="hint">facultative, affichée au choix du rôle</span>
          <input value={description} onChange={(e) => setDescription(e.target.value)} autoComplete="off" />
        </label>
        {scopes.map((sc) => (
          <fieldset key={sc.id} className="stack-s">
            <legend>
              <b>{sc.label}</b>
            </legend>
            {sc.text && <span className="muted small">{sc.text}</span>}
            {catalog
              .filter((p) => p.scope === sc.id)
              .map((p) => (
                <label key={p.id} className="check">
                  <input type="checkbox" checked={perms.has(p.id)} onChange={() => toggle(p.id)} />
                  <span>
                    {p.label}
                    {p.text && <span className="muted"> — {p.text}</span>}
                  </span>
                </label>
              ))}
          </fieldset>
        ))}
        <ErrorNote error={act.error} />
      </div>
    </Modal>
  );
}

function RolesPanel({ roles, reload }: { roles: RoleDef[]; reload: () => void }) {
  const { data: catalog, error } = useLoad(() => api.get<PermissionDef[]>("/permissions"), []);
  const [editing, setEditing] = useState<{ role?: RoleDef; copy?: RoleDef } | null>(null);
  const act = useAction();
  return (
    <section className="panel stack">
      <div className="panel-head">
        <div>
          <h2>Rôles</h2>
          <div className="muted small">
            Un rôle est un ensemble de permissions. Les rôles intégrés suivent les mises à jour de DFIR Lab et ne se modifient pas :
            dupliquez-les pour créer les vôtres.
          </div>
        </div>
        <button className="primary spacer" disabled={!catalog} onClick={() => setEditing({})}>
          Nouveau rôle
        </button>
      </div>
      <ErrorNote error={error || act.error} />
      {roles.length === 0 ? (
        <Empty title="Aucun rôle" />
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Rôle</th>
                <th>Permissions</th>
                <th>Comptes</th>
                <th>Membres de dossier</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {roles.map((r) => (
                <tr key={r.name}>
                  <td>
                    <b>{r.label}</b> {r.builtin && <span className="badge">Intégré</span>}
                    {r.description && <div className="muted small">{r.description}</div>}
                  </td>
                  <td className="small">
                    {r.all_permissions
                      ? "Toutes"
                      : r.permissions.length === 0
                        ? "Aucune"
                        : r.permissions.map((p) => catalog?.find((c) => c.id === p)?.label ?? p).join(", ")}
                  </td>
                  <td>{r.users}</td>
                  <td>{r.memberships}</td>
                  <td className="nowrap">
                    <button className="small" disabled={!catalog} onClick={() => setEditing({ copy: r })}>
                      Dupliquer
                    </button>{" "}
                    {!r.builtin && (
                      <>
                        <button className="small" disabled={!catalog} onClick={() => setEditing({ role: r })}>
                          Modifier
                        </button>{" "}
                        <button
                          className="small ghost danger"
                          disabled={r.users + r.memberships > 0}
                          title={r.users + r.memberships > 0 ? "Attribué à des comptes ou à des membres de dossier" : undefined}
                          onClick={() => window.confirm(`Supprimer le rôle ${r.label} ?`) && act.run(() => api.del(`/roles/${r.name}`)).then(reload)}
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
        </div>
      )}
      {editing && catalog && (
        <RoleDialog
          {...editing}
          catalog={catalog}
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

export default function UsersPage() {
  const { user: me, can } = useAuth();
  const [editing, setEditing] = useState<User | "new" | null>(null);
  const [tab, setTab] = useState<"users" | "roles" | "audit">("users");
  const { data, error, reload } = useLoad(() => api.get<User[]>("/users"), []);
  const roles = useLoad(() => api.get<RoleDef[]>("/roles"), []);
  const act = useAction();
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1 className="sr-only">Utilisateurs</h1>
        </div>
        {tab === "users" && (
          <button className="primary spacer" disabled={!roles.data} onClick={() => setEditing("new")}>
            Nouvel utilisateur
          </button>
        )}
      </div>
      <div className="tabs">
        <button className={tab === "users" ? "on" : ""} onClick={() => setTab("users")}>
          Comptes
        </button>
        <button className={tab === "roles" ? "on" : ""} onClick={() => setTab("roles")}>
          Rôles
        </button>
        {can("audit.read") && (
          <button className={tab === "audit" ? "on" : ""} onClick={() => setTab("audit")}>
            Journal d'audit
          </button>
        )}
      </div>
      <ErrorNote error={error || roles.error || act.error} />
      {tab === "users" && (
        <section className="panel table-wrap">
          <table>
            <thead>
              <tr>
                <th>Utilisateur</th>
                <th>Rôle</th>
                <th>Connexion</th>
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
                    {u.display_name && <div className="small">{u.display_name}</div>}
                    <div className="muted small">créé le {fmtDate(u.created_at)}</div>
                  </td>
                  <td>{u.role_label}</td>
                  <td className="small">{[u.sso && "Entra ID", u.has_password && "mot de passe"].filter(Boolean).join(" + ") || "—"}</td>
                  <td>{u.disabled ? <span className="badge err">Désactivé</span> : <span className="badge ok">Actif</span>}</td>
                  <td className="small">{fmtAgo(u.last_login_at)}</td>
                  <td className="nowrap">
                    <button className="small" disabled={!roles.data} onClick={() => setEditing(u)}>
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
      )}
      {tab === "roles" && roles.data && (
        <RolesPanel
          roles={roles.data}
          reload={() => {
            roles.reload();
            reload();
          }}
        />
      )}
      {tab === "audit" && (
        <section className="panel">
          <p className="muted small">
            Les actions sur les preuves n'apparaissent ici qu'avec des numéros. Les noms et chemins sont dans le journal de chaque dossier (menu
            « … » du dossier), effacé avec lui.
          </p>
          <AuditTable path="/audit" />
        </section>
      )}
      {editing && roles.data && (
        <UserDialog
          user={editing === "new" ? undefined : editing}
          roles={roles.data}
          onClose={() => setEditing(null)}
          onDone={() => {
            setEditing(null);
            reload();
            roles.reload();
          }}
        />
      )}
    </div>
  );
}
