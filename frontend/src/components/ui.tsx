import { ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { SEVERITIES, Severity } from "../types";

// ------------------------------------------------------------------ hooks

/** Loads data and optionally re-polls while `pollWhile` returns true. */
export function useLoad<T>(
  fn: () => Promise<T>,
  deps: unknown[],
  opts: { pollMs?: number; pollWhile?: (d: T) => boolean } = {},
) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const optsRef = useRef(opts);
  optsRef.current = opts;

  const reload = useCallback(async () => {
    try {
      const d = await fnRef.current();
      setData(d);
      setError(null);
      return d;
    } catch (e: any) {
      setError(e?.message ?? String(e));
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let stop = false;
    let timer: number | undefined;
    setLoading(true);
    const tick = async () => {
      const d = await reload();
      const o = optsRef.current;
      if (!stop && o.pollMs && d !== null && (!o.pollWhile || o.pollWhile(d))) {
        timer = window.setTimeout(tick, o.pollMs);
      }
    };
    tick();
    return () => {
      stop = true;
      if (timer) window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, error, loading, reload, setData };
}

/** Runs an action, tracking its pending state and error. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setError(null);
    try {
      return await fn();
    } catch (e: any) {
      setError(e?.message ?? String(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run, setError };
}

// ------------------------------------------------------------------ format

const dtf = new Intl.DateTimeFormat("fr-FR", { dateStyle: "short", timeStyle: "medium", timeZone: "UTC" });

export function fmtDate(s?: string | null): string {
  if (!s) return "—";
  const d = new Date(s);
  return isNaN(d.getTime()) ? s : dtf.format(d) + " UTC";
}

export function fmtAgo(s?: string | null): string {
  if (!s) return "jamais";
  const sec = (Date.now() - new Date(s).getTime()) / 1000;
  if (sec < 60) return "à l'instant";
  if (sec < 3600) return `il y a ${Math.round(sec / 60)} min`;
  if (sec < 86400) return `il y a ${Math.round(sec / 3600)} h`;
  return `il y a ${Math.round(sec / 86400)} j`;
}

export function fmtSize(n?: number): string {
  if (!n) return "—";
  const u = ["o", "Ko", "Mo", "Go", "To"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
}

export function shortVersion(v?: string): string {
  if (!v) return "—";
  return /^[0-9a-f]{40}$/.test(v) ? v.slice(0, 12) : v;
}

export const osLabel: Record<string, string> = {
  windows: "Windows",
  linux: "Linux",
  darwin: "macOS",
  any: "Multi-OS",
};

export const sevLabel: Record<Severity, string> = {
  critical: "Critique",
  high: "Élevée",
  medium: "Moyenne",
  low: "Faible",
  informational: "Info",
};

export const engineLabel: Record<string, string> = {
  timeline: "Timeline",
  hayabusa: "Hayabusa",
  chainsaw: "Chainsaw",
  yara: "YARA",
  weblogs: "Logs web",
  linuxlogs: "Journaux Linux",
  memory: "Mémoire",
  ioc: "IOC",
};

export const triageLabel: Record<string, string> = {
  new: "À traiter",
  in_progress: "En cours",
  true_positive: "Vrai positif",
  false_positive: "Faux positif",
  benign: "Bénin",
  suppressed: "Supprimée (règle)",
};

export const iocTypeLabel: Record<string, string> = {
  ip: "IP",
  domain: "Domaine",
  url: "URL",
  hash: "Hash",
  filename: "Nom de fichier",
  path: "Chemin",
  user: "Compte",
  string: "Texte",
};

export function TriageBadge({ s }: { s: string }) {
  const cls = s === "true_positive" ? "err" : s === "in_progress" ? "warn" : s === "new" ? "" : "ok";
  return <span className={`badge ${cls}`}>{triageLabel[s] ?? s}</span>;
}

// ------------------------------------------------------------------ components

export function SevBadge({ s }: { s: Severity }) {
  return <span className={`sev sev-${s}`}>{sevLabel[s] ?? s}</span>;
}

const sevVar: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  informational: "var(--sev-info)",
};

export function SevBar({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const total = SEVERITIES.reduce((a, s) => a + (counts[s] ?? 0), 0);
  if (!total) return <span className="muted small">aucune détection</span>;
  return (
    <div
      className="sevbar"
      title={SEVERITIES.filter((s) => counts[s]).map((s) => `${sevLabel[s]} : ${counts[s]}`).join("\n")}
      role="img"
      aria-label={`${total} détections`}
    >
      {SEVERITIES.map((s) =>
        counts[s] ? <span key={s} style={{ width: `${((counts[s] ?? 0) / total) * 100}%`, background: sevVar[s] }} /> : null,
      )}
    </div>
  );
}

export function SevCounts({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const shown = SEVERITIES.filter((s) => s !== "informational" && counts[s]);
  if (!shown.length) return <span className="muted small">—</span>;
  return (
    <span className="sevcounts">
      {shown.map((s) => (
        <span key={s} className={`sev sev-${s}`} title={sevLabel[s]}>
          {counts[s]}
        </span>
      ))}
    </span>
  );
}

/** The active version of a source or build ("seal tag"). */
export function Seal({ k, v, stale }: { k: string; v?: string; stale?: boolean }) {
  return (
    <span className={`seal${stale ? " stale" : ""}`} title={v}>
      <span className="seal-k">{k}</span>
      <span className="seal-v">{shortVersion(v)}</span>
    </span>
  );
}

const statusMap: Record<string, [string, string]> = {
  queued: ["En attente", "busy"],
  running: ["En cours", "busy"],
  building: ["Génération", "busy"],
  uploading: ["Envoi", "busy"],
  uploaded: ["Reçue", "busy"],
  extracting: ["Extraction", "busy"],
  ready: ["Prête", "ok"],
  done: ["Terminé", "ok"],
  failed: ["Échec", "err"],
  skipped: ["Non applicable", ""],
};

export function Status({ s, label }: { s: string; label?: string }) {
  const [l, cls] = statusMap[s] ?? [s, ""];
  return <span className={`badge ${cls}`}>{label ?? l}</span>;
}

export function Modal({
  title,
  onClose,
  children,
  footer,
  wide,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`modal${wide ? " wide" : ""}`} role="dialog" aria-modal="true" aria-label={title}>
        <div className="panel-head">
          <h2>{title}</h2>
          <button className="ghost small spacer" onClick={onClose} aria-label="Fermer">
            Fermer
          </button>
        </div>
        <div className="panel-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

export function Drawer({ title, onClose, children }: { title: ReactNode; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <aside className="drawer" role="dialog" aria-modal="false">
      <div className="panel-head">
        <div className="grow" style={{ minWidth: 0 }}>
          {title}
        </div>
        <button className="ghost small" onClick={onClose}>
          Fermer
        </button>
      </div>
      <div className="panel-body">{children}</div>
    </aside>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children}
    </div>
  );
}

export function ErrorNote({ error }: { error: string | null | undefined }) {
  if (!error) return null;
  return (
    <div className="notice err" role="alert">
      {error}
    </div>
  );
}

export function Pager({
  total,
  offset,
  limit,
  onChange,
  capped,
}: {
  total: number;
  offset: number;
  limit: number;
  onChange: (o: number) => void;
  capped?: boolean;
}) {
  if (total <= limit && offset === 0) return null;
  return (
    <div className="pager">
      <span className="muted">
        {offset + 1}–{Math.min(offset + limit, total)} sur {capped ? "plus de " : ""}
        {total.toLocaleString("fr-FR")}
      </span>
      <span className="spacer" />
      <button className="small" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        Précédent
      </button>
      <button className="small" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>
        Suivant
      </button>
    </div>
  );
}

export function JsonView({ value }: { value: unknown }) {
  return (
    <div className="codebox">
      <pre>{JSON.stringify(value, null, 2)}</pre>
    </div>
  );
}

export function confirmAction(msg: string): boolean {
  return window.confirm(msg);
}
