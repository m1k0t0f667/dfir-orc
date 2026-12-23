import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { AuditTable } from "../components/AuditTable";
import { RowMenu } from "../components/Menu";
import { Empty, ErrorNote, Modal, fmtAgo, fmtDate, useAction, useConfirm, useLoad } from "../components/ui";
import { TokensTable } from "../components/Tokens";
import { ApiToken, AuthConfig, GroupRole, GroupRoles, Perm, PermissionDef, RoleDef, User } from "../types";

const roleSummary = (r: RoleDef) =>
  r.description || (r.all_permissions ? "toutes les permissions" : `${r.permissions.length} permission(s)`);

function UserDialog({ user, roles, onClose, onDone }: { user?: User; roles: RoleDef[]; onClose: () => void; onDone: () => void }) {
  const { user: me } = useAuth();
  const [username, setUsername] = useState(user?.username ?? "");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState(user?.role ?? "analyst");
  const act = useAction();
  const self = user?.id === me?.id;
  const fromGroups = !!user?.role_from_groups;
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
          {fromGroups && !self && (
            <span className="muted small">Ce rôle vient des groupes Entra ID du compte (onglet Entra ID) et se recalcule à chaque connexion.</span>
          )}
          {roles.map((r) => (
            <label key={r.name} className="check">
              <input type="radio" disabled={self || fromGroups} checked={role === r.name} onChange={() => setRole(r.name)} />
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
  const confirm = useConfirm();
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
                  <td className="row-actions">
                    {r.builtin ? (
                      <>
                        <button className="small" disabled={!catalog} onClick={() => setEditing({ copy: r })}>
                          Dupliquer
                        </button>
                        <span className="no-menu" />
                      </>
                    ) : (
                      <>
                        <button className="small" disabled={!catalog} onClick={() => setEditing({ role: r })}>
                          Modifier
                        </button>
                        <RowMenu
                          label={`Actions du rôle ${r.label}`}
                          items={[
                            !!catalog && { label: "Dupliquer…", onSelect: () => setEditing({ copy: r }) },
                            "separator",
                            {
                              label: "Supprimer…",
                              danger: true,
                              disabled: r.users + r.memberships > 0 ? "Attribué à des comptes ou à des membres de dossier" : undefined,
                              onSelect: () =>
                                confirm({ title: `Supprimer le rôle ${r.label} ?`, text: "Personne ne le porte : aucun compte ne perd de droit.", action: "Supprimer le rôle", danger: true }, () => act.run(() => api.del(`/roles/${r.name}`)).then(reload)),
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

function GroupDialog({ mapping, value, roles, onClose, onDone }: {
  mapping?: GroupRole;
  value?: string;
  roles: RoleDef[];
  onClose: () => void;
  onDone: () => void;
}) {
  const [group, setGroup] = useState(mapping?.value ?? value ?? "");
  const [label, setLabel] = useState(mapping?.label ?? "");
  const [role, setRole] = useState(mapping?.role ?? "viewer");
  const act = useAction();
  const submit = () =>
    act
      .run(() =>
        mapping
          ? api.patch(`/sso/groups/${mapping.id}`, { value: group, label, role })
          : api.post("/sso/groups", { value: group, label, role }),
      )
      .then((r) => r !== undefined && onDone());
  return (
    <Modal
      title={mapping ? "Modifier la correspondance" : "Nouvelle correspondance"}
      onClose={onClose}
      footer={
        <button className="primary" disabled={act.busy || !group.trim()} onClick={submit}>
          Enregistrer
        </button>
      }
    >
      <div className="stack">
        <label className="field">
          Groupe
          <span className="hint">identifiant d'objet du groupe Entra ID (ou valeur du rôle d'application)</span>
          <input value={group} onChange={(e) => setGroup(e.target.value)} autoComplete="off" spellCheck={false} />
        </label>
        <label className="field">
          Libellé
          <span className="hint">le nom du groupe, pour s'y retrouver</span>
          <input value={label} onChange={(e) => setLabel(e.target.value)} autoComplete="off" />
        </label>
        <div className="stack-s">
          <b>Rôle donné</b>
          {roles.map((r) => (
            <label key={r.name} className="check">
              <input type="radio" checked={role === r.name} onChange={() => setRole(r.name)} />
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

/** Groups of Entra ID mapped to roles: who signs in, and with which role. */
function GroupsPanel({ roles, label, onChange }: { roles: RoleDef[]; label: string; onChange: () => void }) {
  const confirm = useConfirm();
  const { data, error, reload } = useLoad(() => api.get<GroupRoles>("/sso/groups"), []);
  const [editing, setEditing] = useState<{ mapping?: GroupRole; value?: string } | null>(null);
  const act = useAction();
  const done = () => {
    reload();
    onChange();
  };
  const move = (i: number, by: number) => {
    if (!data) return;
    const ids = data.mappings.map((m) => m.id);
    [ids[i], ids[i + by]] = [ids[i + by], ids[i]];
    act.run(() => api.post("/sso/groups-order", { ids })).then(done);
  };
  const mappings = data?.mappings ?? [];
  return (
    <section className="panel stack">
      <div className="panel-head">
        <div>
          <h2>Groupes {label}</h2>
          <div className="muted small">
            {mappings.length === 0
              ? "Aucune correspondance : tout compte du locataire se connecte, avec le rôle par défaut. Dès la première correspondance, seuls les membres des groupes listés se connectent."
              : "Seuls les membres de ces groupes se connectent. À chaque connexion, la première correspondance trouvée, dans l'ordre ci-dessous, donne le rôle du compte."}
            {data?.claim && (
              <>
                {" "}
                Groupes lus dans la revendication <code>{data.claim}</code> du jeton.
              </>
            )}
          </div>
        </div>
        <button className="primary spacer" onClick={() => setEditing({})}>
          Nouvelle correspondance
        </button>
      </div>
      <ErrorNote error={error || act.error} />
      {mappings.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Ordre</th>
                <th>Groupe</th>
                <th>Rôle</th>
                <th>Comptes</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {mappings.map((g, i) => (
                <tr key={g.id}>
                  <td className="nowrap">
                    <button className="small ghost" aria-label="Monter" disabled={i === 0 || act.busy} onClick={() => move(i, -1)}>
                      ↑
                    </button>
                    <button
                      className="small ghost"
                      aria-label="Descendre"
                      disabled={i === mappings.length - 1 || act.busy}
                      onClick={() => move(i, 1)}
                    >
                      ↓
                    </button>
                  </td>
                  <td>
                    {g.label && <b>{g.label}</b>}
                    <div className="muted small mono">{g.value}</div>
                  </td>
                  <td>{g.role_label}</td>
                  <td>{g.accounts}</td>
                  <td className="row-actions">
                    <button className="small" onClick={() => setEditing({ mapping: g })}>
                      Modifier
                    </button>
                    <RowMenu
                      label={`Actions de ${g.label || g.value}`}
                      items={[
                        {
                          label: "Supprimer…",
                          danger: true,
                          onSelect: () =>
                            confirm({
                              title: mappings.length === 1 ? "Supprimer la dernière correspondance ?" : `Supprimer la correspondance ${g.label || g.value} ?`,
                              text:
                                mappings.length === 1
                                  ? "Tout compte du locataire pourra de nouveau se connecter, avec le rôle par défaut."
                                  : "Ses membres ne se connecteront plus, sauf par un autre groupe.",
                              action: "Supprimer la correspondance",
                              danger: true,
                            }, () => act.run(() => api.del(`/sso/groups/${g.id}`)).then(done)),
                        },
                      ]}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data && data.seen.length > 0 && (
        <div className="stack-s">
          <b>Groupes vus à la connexion, sans correspondance</b>
          <div className="table-wrap">
            <table>
              <tbody>
                {data.seen.map((g) => (
                  <tr key={g.value}>
                    <td className="mono small">{g.value}</td>
                    <td className="muted small">{g.accounts} compte(s)</td>
                    <td className="nowrap">
                      <button className="small" onClick={() => setEditing({ value: g.value })}>
                        Associer à un rôle
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {editing && (
        <GroupDialog
          {...editing}
          roles={roles}
          onClose={() => setEditing(null)}
          onDone={() => {
            setEditing(null);
            done();
          }}
        />
      )}
    </section>
  );
}

export default function UsersPage() {
  const confirm = useConfirm();
  const { user: me, can } = useAuth();
  const [editing, setEditing] = useState<User | "new" | null>(null);
  const [tab, setTab] = useState<"users" | "roles" | "groups" | "tokens" | "audit">("users");
  const tokens = useLoad(() => (tab === "tokens" ? api.get<ApiToken[]>("/tokens/all") : Promise.resolve(null)), [tab]);
  const cfg = useLoad(() => api.get<AuthConfig>("/auth/config"), []);
  const oidc = cfg.data?.oidc;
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
        {oidc && (
          <button className={tab === "groups" ? "on" : ""} onClick={() => setTab("groups")}>
            Groupes {oidc.label}
          </button>
        )}
        <button className={tab === "tokens" ? "on" : ""} onClick={() => setTab("tokens")}>
          Jetons d'API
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
                  <td>
                    {u.role_label}
                    {u.role_from_groups && <div className="muted small">par ses groupes</div>}
                  </td>
                  <td className="small">{[u.sso && "Entra ID", u.has_password && "mot de passe"].filter(Boolean).join(" + ") || "—"}</td>
                  <td>{u.disabled ? <span className="badge err">Désactivé</span> : <span className="badge ok">Actif</span>}</td>
                  <td className="small">{fmtAgo(u.last_login_at)}</td>
                  <td className="row-actions">
                    <button className="small" disabled={!roles.data} onClick={() => setEditing(u)}>
                      Modifier
                    </button>
                    {u.id === me?.id ? (
                      <span className="no-menu" />
                    ) : (
                      <RowMenu
                        label={`Actions de ${u.username}`}
                        items={[
                          { label: u.disabled ? "Réactiver le compte" : "Désactiver le compte", onSelect: () => act.run(() => api.patch(`/users/${u.id}`, { disabled: !u.disabled })).then(reload) },
                          "separator",
                          {
                            label: "Supprimer…",
                            danger: true,
                            onSelect: () =>
                              confirm({
                                title: `Supprimer le compte ${u.username} ?`,
                                text: "Ses sessions et ses jetons d'API cessent, et il perd l'accès à ses dossiers. Pour seulement l'empêcher de se connecter, désactivez le compte.",
                                action: "Supprimer le compte",
                                danger: true,
                              }, () => act.run(() => api.del(`/users/${u.id}`)).then(reload)),
                          },
                        ]}
                      />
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
      {tab === "groups" && oidc && roles.data && <GroupsPanel roles={roles.data} label={oidc.label} onChange={reload} />}
      {tab === "tokens" && (
        <section className="panel stack">
          <p className="muted small">
            Tous les jetons d'API. Chacun se révoque ici ou par son propriétaire (menu du compte) ; désactiver un compte suspend aussi ses
            jetons.
          </p>
          <ErrorNote error={tokens.error} />
          {tokens.data && <TokensTable tokens={tokens.data} owner onRevoked={tokens.reload} />}
        </section>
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
