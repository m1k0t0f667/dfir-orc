import { FormEvent, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "./auth";
import { api } from "./api";
import { Frame, Zone } from "./components/Shell";
import { ConfirmProvider, ErrorNote, Modal, useAction, useLoad } from "./components/ui";
import { WorkspaceProvider } from "./workspace";
import { TokensDialog } from "./components/Tokens";
import { Palette, ShortcutsDialog, useGlobalKeys } from "./components/Palette";
import { AuthConfig } from "./types";
import Dashboard from "./pages/Dashboard";
import { CaseDetail } from "./pages/Cases";
import CaseDelete from "./pages/CaseDelete";
import CaseList from "./pages/CaseList";
import Collectors, { CollectorDetail } from "./pages/Collectors";
import CollectorBuilder from "./pages/CollectorBuilder";
import Collections from "./pages/Collections";
import CollectionDetail from "./pages/CollectionDetail";
import SourcesPage from "./pages/Sources";
import YaraPage from "./pages/Yara";
import SigmaPage from "./pages/Sigma";
import UsersPage from "./pages/Users";
import JobsPage from "./pages/Jobs";
import LibraryPage from "./pages/Library";
import IocsPage from "./pages/Iocs";

/** Why a sign-in with the identity provider failed (internal/sso). */
const ssoErrors: Record<string, string> = {
  denied: "La connexion a été refusée par le fournisseur d'identité.",
  expired: "La connexion a expiré ou a été ouverte dans un autre navigateur. Recommencez.",
  invalid: "La réponse du fournisseur d'identité n'a pas pu être vérifiée.",
  collision: "Un compte local porte déjà ce nom. Un administrateur doit le renommer ou le supprimer avant votre première connexion.",
  disabled: "Ce compte est désactivé.",
  unavailable: "Le fournisseur d'identité est injoignable. Réessayez plus tard.",
  not_allowed: "Votre compte n'appartient à aucun groupe autorisé à accéder à DFIR Lab. Demandez l'accès à un administrateur.",
  overage:
    "Vous appartenez à trop de groupes pour que le fournisseur d'identité les transmette. Un administrateur doit limiter les groupes envoyés à DFIR Lab (groupes attribués à l'application).",
};

function Login() {
  const { login } = useAuth();
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const act = useAction();
  const cfg = useLoad(() => api.get<AuthConfig>("/auth/config"), []);
  const [rescue, setRescue] = useState(false);
  // The provider sends the browser back here with a code when it fails.
  const [ssoError] = useState(() => {
    const code = new URLSearchParams(window.location.search).get("sso_error");
    if (code) window.history.replaceState(null, "", window.location.pathname);
    return code ? (ssoErrors[code] ?? "La connexion a échoué.") : null;
  });
  const oidc = cfg.data?.oidc;
  // Without a provider the form always shows: an administrator must sign in.
  const local = cfg.data ? (oidc ? cfg.data.local : "on") : cfg.error ? "on" : undefined;
  const showForm = local === "on" || (local === "admin" && rescue);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    act.run(() => login(u, p));
  };
  return (
    <div className="login">
      <form className="panel" onSubmit={submit}>
        <div className="panel-head">
          <img src="/icon.svg" alt="" width={22} height={22} />
          <h2>DFIR Lab</h2>
        </div>
        <div className="panel-body stack">
          <ErrorNote error={ssoError} />
          {oidc && (
            <a className="btn primary" href={oidc.login}>
              Se connecter avec {oidc.label}
            </a>
          )}
          {/* With a provider, the password may serve the break-glass administrator only. */}
          {oidc && local === "admin" && !rescue && (
            <button type="button" className="ghost small" onClick={() => setRescue(true)}>
              Compte de secours (administrateur)
            </button>
          )}
          {oidc && local === "on" && <div className="muted small">ou avec un compte local :</div>}
          {oidc && local === "admin" && rescue && (
            <div className="muted small">Compte administrateur de secours, à n'utiliser que si {oidc.label} est indisponible :</div>
          )}
          {showForm && (
            <>
              <label className="field">
                Utilisateur
                <input autoFocus autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} required />
              </label>
              <label className="field">
                Mot de passe
                <input type="password" autoComplete="current-password" value={p} onChange={(e) => setP(e.target.value)} required />
              </label>
              <ErrorNote error={act.error} />
              <button className={oidc ? "" : "primary"} disabled={act.busy}>
                Se connecter
              </button>
            </>
          )}
        </div>
      </form>
    </div>
  );
}

function PasswordDialog({ onClose }: { onClose: () => void }) {
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [done, setDone] = useState(false);
  const act = useAction();
  return (
    <Modal
      title="Changer mon mot de passe"
      onClose={onClose}
      footer={
        done ? (
          <button onClick={onClose}>Fermer</button>
        ) : (
          <button
            className="primary"
            disabled={act.busy || next.length < 10}
            onClick={() => act.run(() => api.post("/auth/password", { current: cur, new: next })).then((r) => r !== undefined && setDone(true))}
          >
            Changer le mot de passe
          </button>
        )
      }
    >
      {done ? (
        <div className="notice ok">Mot de passe changé.</div>
      ) : (
        <div className="stack">
          <label className="field">
            Mot de passe actuel
            <input type="password" value={cur} onChange={(e) => setCur(e.target.value)} />
          </label>
          <label className="field">
            Nouveau mot de passe <span className="hint">10 caractères minimum</span>
            <input type="password" value={next} onChange={(e) => setNext(e.target.value)} />
          </label>
          <ErrorNote error={act.error} />
        </div>
      )}
    </Modal>
  );
}

/** Under the workspace: G then D or T goes to the case being worked on. */
function GlobalKeys(props: Parameters<typeof useGlobalKeys>[0]) {
  useGlobalKeys(props);
  return null;
}

function Shell() {
  const { can } = useAuth();
  const [pw, setPw] = useState(false);
  const [tokens, setTokens] = useState(false);
  const [palette, setPalette] = useState(false);
  const [help, setHelp] = useState(false);
  return (
    <WorkspaceProvider>
      <GlobalKeys onPalette={() => setPalette((p) => !p)} onShortcuts={() => setHelp(true)} />
      <Frame onPassword={() => setPw(true)} onTokens={() => setTokens(true)} onPalette={() => setPalette(true)}>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/cases" element={<CaseList />} />
          <Route path="/cases/:id" element={<CaseDetail />} />
          <Route path="/cases/:id/delete" element={<CaseDelete />} />
          <Route path="/collections/:id" element={<CollectionDetail />} />
          <Route
            element={
              <Zone
                label="Collecte"
                pages={[
                  ["/collectors", "Collecteurs"],
                  ["/library", "Bibliothèque"],
                  ["/collections", "Collectes"],
                ]}
              />
            }
          >
            <Route path="/collectors" element={<Collectors />} />
            <Route path="/collectors/new" element={<CollectorBuilder />} />
            <Route path="/collectors/:id" element={<CollectorDetail />} />
            <Route path="/collections" element={<Collections />} />
            <Route path="/library" element={<LibraryPage />} />
          </Route>
          <Route
            element={
              <Zone
                label="Règles et sources"
                pages={[
                  ["/sources", "Sources et mises à jour"],
                  ["/yara", "Règles YARA"],
                  ["/sigma", "Règles Sigma"],
                  ["/iocs", "IOC"],
                ]}
              />
            }
          >
            <Route path="/sources" element={<SourcesPage />} />
            <Route path="/yara" element={<YaraPage />} />
            <Route path="/sigma" element={<SigmaPage />} />
            <Route path="/iocs" element={<IocsPage />} />
          </Route>
          <Route
            element={
              <Zone
                label="Administration"
                pages={can("users.manage") ? [["/jobs", "Tâches"], ["/users", "Utilisateurs"]] : [["/jobs", "Tâches"]]}
              />
            }
          >
            <Route path="/jobs" element={<JobsPage />} />
            <Route path="/users" element={can("users.manage") ? <UsersPage /> : <Navigate to="/" />} />
          </Route>
          <Route path="*" element={<Navigate to="/" />} />
        </Routes>
      </Frame>
      {pw && <PasswordDialog onClose={() => setPw(false)} />}
      {tokens && <TokensDialog onClose={() => setTokens(false)} />}
      {help && <ShortcutsDialog onClose={() => setHelp(false)} />}
      {palette && <Palette onClose={() => setPalette(false)} onShortcuts={() => setHelp(true)} onPassword={() => setPw(true)} onTokens={() => setTokens(true)} />}
    </WorkspaceProvider>
  );
}

export default function App() {
  const { user, ready } = useAuth();
  if (!ready) return null;
  if (!user) return <Login />;
  return (
    <ConfirmProvider>
      <Shell />
    </ConfirmProvider>
  );
}
