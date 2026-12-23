import { createContext, useContext } from "react";
import { api } from "../api";
import { useCan } from "../workspace";
import { Menu, MenuItem } from "./Menu";
import { Highlight, iocTypeLabel } from "./ui";

/**
 * What a value read in evidence can do, where it is shown: the case it belongs
 * to, where to say what happened, and how to highlight it in a timeline that
 * is already open.
 */
export type ValueContext = {
  caseId: number | null;
  say: (message: string) => void;
  /** Set by a timeline: highlighting keeps its period and machine. */
  highlight?: (value: string) => void;
};
const Ctx = createContext<ValueContext>({ caseId: null, say: () => undefined });
export const ValueActions = Ctx.Provider;

/** Flattens an evidence object into "a.b.c" / value lines. */
export function flatten(value: unknown, path = "", out: [string, string][] = []): [string, string][] {
  if (value === null || value === undefined || value === "") return out;
  if (Array.isArray(value) && value.every((v) => typeof v !== "object")) out.push([path, value.join(", ")]);
  else if (typeof value === "object") for (const [k, v] of Object.entries(value)) flatten(v, path ? `${path}.${k}` : k, out);
  else out.push([path || "valeur", String(value)]);
  return out;
}

/**
 * A value from evidence, as a button opening what can be done with it: pivot
 * in the case, highlight in the timeline, add to the indicators, copy.
 */
export function ValueMenu({ value, q = "" }: { value: string; q?: string }) {
  const can = useCan();
  const { caseId, say, highlight } = useContext(Ctx);
  const at = caseId ? `/cases/${caseId}` : "";
  const text = encodeURIComponent(value);
  const addIoc = () =>
    api
      .post<{ type: string }>("/iocs", { case_id: caseId, value })
      .then((r) => say(`Ajouté aux IOC du dossier (${iocTypeLabel[r.type] ?? r.type}) : ${value}. La recherche est relancée sur ses collectes.`))
      .catch((e) => say(`IOC non ajouté : ${e?.message ?? e}`));
  const copy = () =>
    navigator.clipboard
      .writeText(value)
      .then(() => say("Copié."))
      .catch(() => say("Le navigateur a refusé la copie."));
  const items: MenuItem[] = [
    ...(caseId
      ? ([
          { label: "Pivoter dans le dossier", icon: "pivot", to: `${at}?tab=pivot&q=${text}` },
          { label: "Surligner dans la timeline", icon: "timeline", ...(highlight ? { onSelect: () => highlight(value) } : { to: `${at}?tab=timeline&q=${text}` }) },
        ] satisfies MenuItem[])
      : []),
    ...(caseId && can("iocs.write", caseId) ? ([{ label: "Ajouter aux IOC du dossier", icon: "tag", onSelect: addIoc }] satisfies MenuItem[]) : []),
    { label: "Copier", onSelect: copy },
  ];
  return (
    <Menu label={value} className="value" align="start" items={items}>
      <Highlight text={value} q={q} />
    </Menu>
  );
}

const MAX_FIELDS = 80;

/** The fields of an evidence object, each value with its menu. */
export function Fields({ data, q = "" }: { data: unknown; q?: string }) {
  const all = flatten(data);
  if (!all.length) return null;
  return (
    <>
      <dl className="evidence">
        {all.slice(0, MAX_FIELDS).map(([k, v], i) => (
          <div key={i}>
            <dt>{k}</dt>
            <dd>
              <ValueMenu value={v} q={q} />
            </dd>
          </div>
        ))}
      </dl>
      {all.length > MAX_FIELDS && <p className="muted small">{all.length - MAX_FIELDS} champs de plus dans le JSON brut.</p>}
    </>
  );
}
