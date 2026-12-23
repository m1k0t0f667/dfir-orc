import { memo, PointerEvent as ReactPointerEvent, useEffect, useRef, useState } from "react";

/** Events per machine and per slice of a period, with the slices holding serious findings (ADR 0031). */
export type DensityHost = { collection_id: number; collection_name: string; hostname: string; total: number; counts: number[]; critical: number[]; high: number[] };
export type Density = { from: string | null; to: string | null; buckets: number; step_seconds: number; hosts: DensityHost[] };

const LANE = 24; // px, as in the stylesheet
const CLICK = 4; // px under which a drag is a click
const nf = (n: number) => n.toLocaleString("fr-FR");
const utc = (o: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat("fr-FR", { ...o, timeZone: "UTC" });
const FMT = {
  month: utc({ month: "short", year: "numeric" }),
  day: utc({ day: "numeric", month: "short" }),
  minute: utc({ day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }),
  second: utc({ hour: "2-digit", minute: "2-digit", second: "2-digit" }),
};
/** A time written with the precision the period calls for. */
function label(t: number, width: number): string {
  const f = width > 400 * 86400e3 ? FMT.month : width > 3 * 86400e3 ? FMT.day : width > 3600e3 ? FMT.minute : FMT.second;
  return f.format(t);
}

const Bars = memo(function Bars({ h, n }: { h: DensityHost; n: number }) {
  const top = Math.max(1, ...h.counts);
  return (
    <svg viewBox={`0 0 ${n} ${LANE}`} preserveAspectRatio="none" aria-hidden="true">
      {h.counts.map((v, i) => {
        if (!v) return null;
        // Square root: a slice with ten events still shows next to one with ten thousand.
        const y = 3 + Math.sqrt(v / top) * 12;
        return <rect key={i} className="bar" x={i + 0.1} y={LANE - y} width={0.8} height={y} />;
      })}
      {h.high.map((i) => (
        <rect key={`h${i}`} className="high" x={i + 0.15} y={0} width={0.7} height={5} />
      ))}
      {h.critical.map((i) => (
        <rect key={`c${i}`} className="crit" x={i + 0.15} y={0} width={0.7} height={9} />
      ))}
    </svg>
  );
});

/**
 * One track per machine over the period shown. Dragging across the tracks
 * chooses a period, a click goes to the first event of that instant, and the
 * name of a machine keeps its events only.
 */
export function Lanes({
  data,
  stale,
  error,
  onRetry,
  expected,
  host,
  onHost,
  cursor,
  onPeriod,
  onPoint,
}: {
  data: Density | null;
  /** The tracks on screen are those of the previous period. */
  stale: boolean;
  error: string | null;
  onRetry: () => void;
  /** How many tracks to keep room for while they load. */
  expected: number;
  /** The machine the list is narrowed to, if any. */
  host: number | null;
  /** Absent for a single collection: there is nothing to choose. */
  onHost?: (id: number | null) => void;
  /** The current event of the list. */
  cursor: { collection_id: number; ts: number } | null;
  onPeriod: (from: number, to: number) => void;
  onPoint: (ts: number) => void;
}) {
  const plot = useRef<HTMLDivElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const hair = useRef<HTMLElement>(null);
  const [drag, setDrag] = useState<{ x0: number; x1: number } | null>(null);
  const [from, to] = [data?.from ? Date.parse(data.from) : NaN, data?.to ? Date.parse(data.to) : NaN];
  const width = to - from;
  const hosts = data?.hosts ?? [];
  const ready = !!data && !isNaN(width) && width > 0 && !stale;

  // Escape gives up a selection being drawn.
  useEffect(() => {
    if (!drag) return;
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setDrag(null);
    window.addEventListener("keydown", esc, true);
    return () => window.removeEventListener("keydown", esc, true);
  }, [drag]);

  if (error)
    return (
      <div className="lanes">
        <p className="lanes-note" role="alert">
          L'activité par machine n'a pas pu être calculée : {error} <button onClick={onRetry}>Réessayer</button>
        </p>
      </div>
    );
  if (data && (isNaN(width) || hosts.length === 0)) return null; // no dated event: the list says so
  if (!data) return <div className="lanes skeleton" style={{ height: Math.min(Math.max(expected, 1), 8) * LANE + 18 }} aria-hidden="true" />;

  const place = (e: ReactPointerEvent) => {
    const r = plot.current!.getBoundingClientRect();
    const x = Math.min(Math.max((e.clientX - r.left) / r.width, 0), 1);
    const lane = hosts[Math.min(Math.max(Math.floor((e.clientY - r.top) / LANE), 0), hosts.length - 1)];
    return { x, lane, t: from + x * width };
  };
  const show = (e: ReactPointerEvent) => {
    const el = tip.current;
    if (!el || !ready) return;
    const { x, lane, t } = place(e);
    const n = lane.counts[Math.min(Math.floor(x * data.buckets), data.buckets - 1)] ?? 0;
    el.textContent = `${label(t, Math.min(width, 3 * 86400e3))} UTC, ${lane.hostname || lane.collection_name} : ${nf(n)} événement${n > 1 ? "s" : ""}`;
    el.style.left = `${x * 100}%`;
    el.dataset.side = x > 0.6 ? "left" : "right";
    el.hidden = false;
    if (hair.current) {
      hair.current.style.left = `${x * 100}%`;
      hair.current.hidden = false;
    }
  };
  const hide = () => {
    if (tip.current) tip.current.hidden = true;
    if (hair.current) hair.current.hidden = true;
  };

  const ticks = [0, 0.25, 0.5, 0.75, 1];
  const [a, b] = drag ? [Math.min(drag.x0, drag.x1), Math.max(drag.x0, drag.x1)] : [0, 0];
  return (
    <div className={`lanes${stale ? " is-loading" : ""}`} role="group" aria-label="Activité par machine sur la période">
      <div className="lanes-rows">
        {hosts.map((h) => {
          const name = h.hostname || h.collection_name;
          const about = `${name} : ${nf(h.total)} événement${h.total > 1 ? "s" : ""} sur la période`;
          const at = cursor && cursor.collection_id === h.collection_id && cursor.ts >= from && cursor.ts <= to ? (cursor.ts - from) / width : null;
          return (
            <div key={h.collection_id} className={`lane${host !== null && host !== h.collection_id ? " off" : ""}`}>
              {onHost ? (
                <button className="ghost mono" aria-pressed={host === h.collection_id} title={`${about}. Ne voir que cette machine`} onClick={() => onHost(host === h.collection_id ? null : h.collection_id)}>
                  <span className="ellipsis">{name}</span>
                </button>
              ) : (
                <span className="muted ellipsis" title={about}>
                  Activité
                </span>
              )}
              <div className="lane-track">
                <Bars h={h} n={data.buckets} />
                {at !== null && <i className="lane-cursor" style={{ left: `${at * 100}%` }} />}
              </div>
            </div>
          );
        })}
        <div
          ref={plot}
          className="lanes-plot"
          onPointerDown={(e) => {
            if (!ready || e.button !== 0) return;
            e.currentTarget.setPointerCapture(e.pointerId);
            const { x } = place(e);
            setDrag({ x0: x, x1: x });
          }}
          onPointerMove={(e) => {
            show(e);
            if (drag) setDrag({ ...drag, x1: place(e).x });
          }}
          onPointerLeave={hide}
          onPointerCancel={() => setDrag(null)}
          onPointerUp={(e) => {
            if (!drag) return;
            setDrag(null);
            const { x, t } = place(e);
            if (Math.abs(x - drag.x0) * plot.current!.getBoundingClientRect().width < CLICK) return onPoint(t);
            // Whole seconds, as the period fields hold them.
            const [lo, hi] = [Math.min(drag.x0, x), Math.max(drag.x0, x)];
            onPeriod(Math.floor((from + lo * width) / 1000) * 1000, Math.ceil((from + hi * width) / 1000) * 1000);
          }}
        >
          {drag && b > a && <div className="lanes-brush" style={{ left: `${a * 100}%`, width: `${(b - a) * 100}%` }} />}
          <i ref={hair} className="lanes-hair" hidden />
        </div>
      </div>
      <div className="lanes-axis" aria-hidden="true">
        <span />
        <div>
          {ticks.map((p) => (
            <span key={p} style={{ left: `${p * 100}%` }} data-edge={p === 0 ? "start" : p === 1 ? "end" : undefined}>
              {label(from + p * width, width)}
            </span>
          ))}
          {/* What is under the pointer, written over the scale. */}
          <div ref={tip} className="lanes-tip" hidden />
        </div>
      </div>
    </div>
  );
}
