import { ReactNode, createContext, useCallback, useContext, useEffect, useLayoutEffect, useRef, useState } from "react";
import { SEVERITIES, Severity } from "../types";

// ------------------------------------------------------------------ hooks

/**
 * Loads data and optionally re-polls while `pollWhile` returns true. Only the
 * last request counts: an answer that arrives late never replaces a newer one.
 */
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

  const last = useRef(0);
  const timer = useRef<number>(undefined);

  // Also called by the pages after an action, which may start the polling again.
  const reload = useCallback(async () => {
    const n = ++last.current;
    const latest = () => n === last.current;
    window.clearTimeout(timer.current);
    try {
      const d = await fnRef.current();
      if (latest()) {
        setData(d);
        setError(null);
        const o = optsRef.current;
        if (o.pollMs && (!o.pollWhile || o.pollWhile(d))) timer.current = window.setTimeout(reload, o.pollMs);
      }
      return d;
    } catch (e: any) {
      if (latest()) setError(e?.message ?? String(e));
      return null;
    } finally {
      if (latest()) setLoading(false);
    }
  }, []);

  useEffect(() => {
    setLoading(true);
    reload();
    return () => {
      last.current++;
      window.clearTimeout(timer.current);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, error, loading, reload, setData };
}

/** `value`, once it has stopped changing for `ms`. */
export function useSettled<T>(value: T, ms: number): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setSettled(value), ms);
    return () => window.clearTimeout(t);
  }, [value, ms]);
  return settled;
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

/** Sortable UTC form, to the second: what evidence lists show. */
export function fmtIso(s?: string | null): string {
  if (!s) return "—";
  const d = new Date(s);
  return isNaN(d.getTime()) ? s : d.toISOString().slice(0, 19).replace("T", " ");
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
  processes: "Processus",
  ioc: "IOC",
};

export const triageLabel: Record<string, string> = {
  new: "À traiter",
  in_progress: "En cours",
  true_positive: "Vrai positif",
  false_positive: "Faux positif",
  benign: "Bénin",
  suppressed: "Masquée (règle)",
};

export const iocTypeLabel: Record<string, string> = {
  ip: "IP",
  domain: "Domaine",
  hostname: "Nom de machine",
  url: "URL",
  hash: "Hash",
  filename: "Nom de fichier",
  path: "Chemin",
  registry: "Clé de registre",
  user: "Compte utilisateur",
  string: "Texte",
};

export function TriageBadge({ s }: { s: string }) {
  const cls = s === "true_positive" ? "err" : s === "in_progress" ? "warn" : s === "new" ? "" : "ok";
  return <span className={`badge ${cls}`}>{triageLabel[s] ?? s}</span>;
}

// ------------------------------------------------------------------ components

const sevLevel: Record<string, number> = { high: 3, medium: 2, low: 1 };

/** Severity sign: bars by level, a filled square for critical. Readable without its colour. */
export function SevSign({ s, label = true }: { s: Severity; label?: boolean }) {
  const a11y = label ? { role: "img", "aria-label": sevLabel[s] ?? s } : { "aria-hidden": true };
  if (s === "critical")
    return (
      <svg className="sev-sign sev-critical" viewBox="0 0 14 14" {...a11y}>
        <rect x="1" y="1" width="12" height="12" rx="3" fill="currentColor" />
        <path d="M7 3.8v3.8M7 10h.01" stroke="var(--panel)" strokeWidth="1.7" strokeLinecap="round" />
      </svg>
    );
  return (
    <svg className={`sev-sign sev-${s}`} viewBox="0 0 14 14" {...a11y}>
      {[0, 1, 2].map((i) => (
        <rect
          key={i}
          x={1 + i * 4.5}
          y={9 - i * 3.5}
          width="3"
          height={4 + i * 3.5}
          rx="1"
          fill="currentColor"
          opacity={i < (sevLevel[s] ?? 0) ? 1 : 0.25}
        />
      ))}
    </svg>
  );
}

export function SevBadge({ s }: { s: Severity }) {
  return (
    <span className="sev">
      <SevSign s={s} label={false} />
      {sevLabel[s] ?? s}
    </span>
  );
}

/** A number of findings of one severity. */
export function SevCount({ s, n }: { s: Severity; n: number }) {
  return (
    <span className="sev" title={sevLabel[s]}>
      <SevSign s={s} />
      {n.toLocaleString("fr-FR")}
    </span>
  );
}

const sevVar: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  informational: "var(--line-3)",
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
        <SevCount key={s} s={s} n={counts[s] ?? 0} />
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
  moving: ["Déplacement", "busy"],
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
  const ref = useRef<HTMLDialogElement>(null);
  // The browser's modal dialog keeps the focus inside, and gives it back on close.
  useLayoutEffect(() => {
    const d = ref.current!;
    const before = document.activeElement as HTMLElement | null;
    const wanted = d.contains(before) ? before : d.querySelector<HTMLElement>("[data-autofocus], .panel-body :is(input, select, textarea):not(:disabled)");
    d.showModal();
    (wanted ?? d).focus();
    return () => {
      d.close();
      if (!d.contains(before)) before?.focus();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      className={`modal${wide ? " wide" : ""}`}
      aria-label={title}
      tabIndex={-1}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div className="panel-head">
        <h2>{title}</h2>
        <button className="ghost small spacer" onClick={onClose}>
          Fermer
        </button>
      </div>
      <div className="panel-body">{children}</div>
      {footer && <div className="modal-foot">{footer}</div>}
    </dialog>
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

// ------------------------------------------------------------------ pagination

export const PAGE_SIZES = [50, 100, 200, 500];

/**
 * Pagination state for a list. The page size is remembered per list (`key`),
 * and the offset goes back to 0 as soon as `resetOn` changes, in the same
 * render, so a filter change triggers a single request.
 */
export function usePager(key: string, defaultLimit: number, resetOn: unknown[]) {
  const storageKey = `pageSize:${key}`;
  const [limit, setLimitState] = useState(() => {
    const v = Number(localStorage.getItem(storageKey));
    return PAGE_SIZES.includes(v) ? v : defaultLimit;
  });
  const [offset, setOffset] = useState(0);
  const resetKey = JSON.stringify(resetOn);
  const [prevReset, setPrevReset] = useState(resetKey);
  if (resetKey !== prevReset) {
    setPrevReset(resetKey);
    setOffset(0);
  }
  const anchor = useRef<HTMLDivElement>(null);
  const scrollUp = () => {
    const el = anchor.current;
    const scroller = el?.closest(".scroll");
    if (!el || !scroller) return;
    if (el === scroller) el.scrollTop = 0;
    else if (el.getBoundingClientRect().top < scroller.getBoundingClientRect().top) el.scrollIntoView({ block: "start" });
  };
  const go = (o: number) => {
    setOffset(Math.max(0, o));
    scrollUp();
  };
  const setLimit = (l: number) => {
    localStorage.setItem(storageKey, String(l));
    setLimitState(l);
    // Stay on the page holding the first visible row.
    setOffset((o) => Math.floor(o / l) * l);
  };
  return { offset, limit, go, setLimit, anchor };
}

/** Page numbers to show: first, last and the neighbours of the current one, with gaps as null. */
function pageWindow(current: number, last: number | null): (number | null)[] {
  const pages = new Set<number>([1, current - 1, current, current + 1]);
  if (current <= 3) [2, 3, 4].forEach((p) => pages.add(p));
  if (last !== null) {
    pages.add(last);
    if (current >= last - 2) [last - 3, last - 2, last - 1].forEach((p) => pages.add(p));
  }
  const max = last ?? current + 1;
  const sorted = [...pages].filter((p) => p >= 1 && p <= max).sort((a, b) => a - b);
  const out: (number | null)[] = [];
  sorted.forEach((p, i) => {
    if (i > 0 && p - sorted[i - 1] > 1) out.push(p - sorted[i - 1] === 2 ? p - 1 : null);
    out.push(p);
  });
  if (last === null) out.push(null);
  return out;
}

export function Pager({
  total,
  offset,
  limit,
  onChange,
  onLimit,
  capped,
  loading,
  compact,
}: {
  total: number;
  offset: number;
  limit: number;
  onChange: (o: number) => void;
  /** Lets the user pick the page size. */
  onLimit?: (l: number) => void;
  /** `total` is a lower bound: the last page is unknown. */
  capped?: boolean;
  loading?: boolean;
  /** Short variant for the top of a list: range and arrows only. */
  compact?: boolean;
}) {
  const [jump, setJump] = useState("");
  const pages = Math.max(1, Math.ceil(total / limit));
  const current = Math.floor(offset / limit) + 1;
  const hasNext = offset + limit < total;
  const fits = total <= limit && offset === 0;
  if (fits && (compact || !onLimit || total <= PAGE_SIZES[0])) return null;
  const goPage = (p: number) => onChange((Math.min(Math.max(1, p), pages) - 1) * limit);
  const n = (v: number) => v.toLocaleString("fr-FR");
  const range = (
    <span className="muted nowrap">
      {total === 0 ? "0" : `${n(offset + 1)}–${n(Math.min(offset + limit, total))}`} sur {capped ? "plus de " : ""}
      {n(total)}
    </span>
  );
  if (compact)
    return (
      <div className="pager top" aria-busy={loading}>
        {range}
        <span className="spacer" />
        <button className="small" disabled={offset === 0} onClick={() => goPage(current - 1)} aria-label="Page précédente">
          ‹
        </button>
        <span className="small nowrap">
          Page {n(current)}
          {capped ? "" : ` / ${n(pages)}`}
        </span>
        <button className="small" disabled={!hasNext} onClick={() => goPage(current + 1)} aria-label="Page suivante">
          ›
        </button>
      </div>
    );
  return (
    <nav className="pager" aria-label="Pagination" aria-busy={loading}>
      {range}
      {onLimit && (
        <select className="small" value={limit} onChange={(e) => onLimit(Number(e.target.value))} aria-label="Lignes par page">
          {PAGE_SIZES.map((s) => (
            <option key={s} value={s}>
              {s} par page
            </option>
          ))}
        </select>
      )}
      <span className="spacer" />
      {pages > 1 && (
        <>
          <button className="small" disabled={offset === 0} onClick={() => goPage(current - 1)}>
            ‹ Précédent
          </button>
          {pageWindow(current, capped ? null : pages).map((p, i) =>
            p === null ? (
              <span key={`gap${i}`} className="muted pager-gap">
                …
              </span>
            ) : (
              <button
                key={p}
                className={`small pager-num${p === current ? " current" : ""}`}
                aria-current={p === current ? "page" : undefined}
                onClick={() => p !== current && goPage(p)}
              >
                {n(p)}
              </button>
            ),
          )}
          <button className="small" disabled={!hasNext} onClick={() => goPage(current + 1)}>
            Suivant ›
          </button>
          {pages > 7 && (
            <form
              className="row pager-jump"
              onSubmit={(e) => {
                e.preventDefault();
                const p = parseInt(jump, 10);
                if (p > 0) goPage(p);
                setJump("");
              }}
            >
              <input
                className="small"
                inputMode="numeric"
                placeholder="Page…"
                aria-label="Aller à la page"
                value={jump}
                onChange={(e) => setJump(e.target.value.replace(/\D/g, ""))}
              />
            </form>
          )}
        </>
      )}
    </nav>
  );
}

/** Text with every occurrence of the search highlighted. */
export function Highlight({ text, q }: { text: string; q: string }) {
  const needle = q.trim().toLowerCase();
  const hay = text.toLowerCase();
  // Lowercasing can change the length of some scripts: the offsets would be wrong.
  if (needle.length < 2 || hay.length !== text.length) return <>{text}</>;
  const out: ReactNode[] = [];
  let from = 0;
  for (let at = hay.indexOf(needle); at >= 0; at = hay.indexOf(needle, from)) {
    out.push(text.slice(from, at), <mark key={at}>{text.slice(at, at + needle.length)}</mark>);
    from = at + needle.length;
  }
  return (
    <>
      {out}
      {text.slice(from)}
    </>
  );
}

export function JsonView({ value }: { value: unknown }) {
  return (
    <div className="codebox">
      <pre>{JSON.stringify(value, null, 2)}</pre>
    </div>
  );
}

/** A question asked before an action that removes or restarts something. */
export interface Question {
  /** The question itself: "Supprimer la source SigmaHQ ?" */
  title: string;
  /** What the action does and what it leaves in place. */
  text: ReactNode;
  /** Label of the button that goes on: a verb, never "OK". */
  action: string;
  /** The action removes something: the focus starts on "Annuler". */
  danger?: boolean;
}

const ConfirmContext = createContext<(q: Question, run: () => unknown) => void>(() => undefined);

/** Shows the dialog of useConfirm, one question at a time. */
export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [asked, setAsked] = useState<(Question & { run: () => unknown }) | null>(null);
  const ask = useCallback((q: Question, run: () => unknown) => setAsked({ ...q, run }), []);
  const close = () => setAsked(null);
  return (
    <ConfirmContext.Provider value={ask}>
      {children}
      {asked && (
        <Modal
          title={asked.title}
          onClose={close}
          footer={
            <>
              <button data-autofocus={asked.danger ? "" : undefined} onClick={close}>
                Annuler
              </button>
              <button
                className={asked.danger ? "danger" : "primary"}
                data-autofocus={asked.danger ? undefined : ""}
                onClick={() => {
                  close();
                  asked.run();
                }}
              >
                {asked.action}
              </button>
            </>
          }
        >
          <div className="confirm-text">{asked.text}</div>
        </Modal>
      )}
    </ConfirmContext.Provider>
  );
}

/**
 * Asks before an action, in a dialog of the application:
 * `confirm({ title, text, action, danger }, () => act.run(...))`.
 */
export const useConfirm = () => useContext(ConfirmContext);
