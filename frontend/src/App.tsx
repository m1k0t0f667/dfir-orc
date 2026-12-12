import { FormEvent, useState } from "react";
import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "./auth";
import { api } from "./api";
import { ErrorNote, Modal, useAction, useLoad } from "./components/ui";
import Dashboard from "./pages/Dashboard";
import Cases, { CaseDetail } from "./pages/Cases";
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

function Login() {
  const { login } = useAuth();
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const act = useAction();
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
          <label className="field">
            Utilisateur
            <input autoFocus autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} required />
          </label>
          <label className="field">
            Mot de passe
            <input type="password" autoComplete="current-password" value={p} onChange={(e) => setP(e.target.value)} required />
          </label>
          <ErrorNote error={act.error} />
          <button className="primary" disabled={act.busy}>
            Se connecter
          </button>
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

const roleLabel = { admin: "Administrateur", analyst: "Analyste", viewer: "Lecteur" };

function Shell() {
  const { user, logout, can } = useAuth();
  const [pw, setPw] = useState(false);
  const dash = useLoad(() => api.get<{ sources: { updates_available: number } }>("/dashboard"), [], { pollMs: 60000 });
  const updates = dash.data?.sources.updates_available ?? 0;
  return (
    <div className="shell">
      <nav className="rail" aria-label="Navigation principale">
        <div className="brand">
          <img src="/icon.svg" alt="" />
          DFIR Lab
        </div>
        <NavLink to="/" end>
          Tableau de bord
        </NavLink>
        <NavLink to="/cases">Dossiers</NavLink>
        <div className="rail-group">Collecte</div>
        <NavLink to="/collectors">Collecteurs</NavLink>
        <NavLink to="/library">Bibliothèque</NavLink>
        <NavLink to="/collections">Collectes</NavLink>
        <div className="rail-group">Détection</div>
        <NavLink to="/sources">
          Sources et mises à jour
          {updates > 0 && <span className="count">{updates}</span>}
        </NavLink>
        <NavLink to="/yara">Règles YARA</NavLink>
        <NavLink to="/sigma">Règles Sigma</NavLink>
        <NavLink to="/iocs">IOC</NavLink>
        <div className="rail-group">Plateforme</div>
        <NavLink to="/jobs">Tâches</NavLink>
        {can("admin") && <NavLink to="/users">Utilisateurs</NavLink>}
        <div className="rail-foot stack-s">
          <div>
            <b>{user?.username}</b>
            <div className="muted">{user && roleLabel[user.role]}</div>
          </div>
          <div className="row">
            <button className="small" onClick={() => setPw(true)}>
              Mot de passe
            </button>
            <button className="small" onClick={logout}>
              Déconnexion
            </button>
          </div>
        </div>
      </nav>
      <main className="main">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/cases" element={<Cases />} />
          <Route path="/cases/:id" element={<CaseDetail />} />
          <Route path="/collectors" element={<Collectors />} />
          <Route path="/collectors/new" element={<CollectorBuilder />} />
          <Route path="/collectors/:id" element={<CollectorDetail />} />
          <Route path="/collections" element={<Collections />} />
          <Route path="/collections/:id" element={<CollectionDetail />} />
          <Route path="/library" element={<LibraryPage />} />
          <Route path="/sources" element={<SourcesPage />} />
          <Route path="/yara" element={<YaraPage />} />
          <Route path="/sigma" element={<SigmaPage />} />
          <Route path="/iocs" element={<IocsPage />} />
          <Route path="/jobs" element={<JobsPage />} />
          <Route path="/users" element={can("admin") ? <UsersPage /> : <Navigate to="/" />} />
          <Route path="*" element={<Navigate to="/" />} />
        </Routes>
      </main>
      {pw && <PasswordDialog onClose={() => setPw(false)} />}
    </div>
  );
}

export default function App() {
  const { user, ready } = useAuth();
  if (!ready) return null;
  return user ? <Shell /> : <Login />;
}
