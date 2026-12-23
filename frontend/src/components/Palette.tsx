import { Fragment, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { useCan, useWorkspace } from "../workspace";
import { Icon, IconName } from "./icons";
import { Modal, iocTypeLabel } from "./ui";

export type Command = {
  label: string;
  icon?: IconName;
  /** Said after the label, in grey: what tells two lines apart. */
  hint?: string;
  /** The keys that do the same without the palette. */
  keys?: string[];
  /** Page of the app. */
  to?: string;
  /** A page outside the router, opened in a new tab. */
  href?: string;
  /** Runs once the palette is closed; with `stay`, the palette stays and shows the answer. */
  run?: () => void | string | Promise<void | string>;
  stay?: boolean;
};
export type CommandGroup = { title: string; items: (Command | false | null | undefined | "")[]; note?: string };

// The screens on display say what they can do: the palette asks them when it opens.
const screens = new Set<{ current: () => CommandGroup | null }>();

/** Adds the commands of a screen to the palette for as long as it is shown. */
export function useCommands(get: () => CommandGroup | null) {
  const latest = useRef(get);
  latest.current = get;
  useEffect(() => {
    screens.add(latest);
    return () => void screens.delete(latest);
  }, []);
}

export const onMac = /Mac|iPhone|iPad/.test(navigator.platform);
/** The key that opens the palette with K: Ctrl+K deletes to the end of the line on a Mac. */
export const MOD = onMac ? "⌘" : "Ctrl";

const plain = (s: string) =>
  s
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();

// Same list as the server (internal/analysis/ioc.go): "rapport.docx" is a file, not a domain.
const FILE_EXTS = new Set(
  `exe dll sys scr com bat cmd ps1 psm1 vbs vbe js jse wsf hta lnk msi msp cpl
  jar war class py pl rb sh elf so ko php php3 php4 php5 php7 phtml phar jsp jspx asp aspx ashx asmx cgi
  zip rar 7z gz tgz tar bz2 xz iso img vhd vhdx doc docx docm xls xlsx xlsm ppt pptx pptm pdf rtf one
  txt log tmp dat bin conf ini cfg xml json yml yaml`.split(/\s+/),
);
const HASHES: Record<number, string> = { 32: "hash MD5", 40: "hash SHA-1", 64: "hash SHA-256", 128: "hash SHA-512" };

/** Eight groups, or fewer around one "::": an hour such as 12:30:45 is not an address. */
function ipv6(v: string) {
  const halves = v.split("::");
  if (!/^[0-9a-f:]+$/.test(v) || halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h ? h.split(":") : []));
  return groups.every((g) => /^[0-9a-f]{1,4}$/.test(g)) && (halves.length === 2 ? groups.length <= 7 : groups.length === 8);
}

/**
 * What a pasted text is, the way the server will read it: an indicator shared
 * "defanged" (hxxp, [.]) is put back first.
 */
export function recognize(text: string): { value: string; kind: string | null } {
  let value = text.trim().replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, ".").replace(/\[:\/\/\]/g, "://").replace(/\[:\]/g, ":");
  value = value.replace(/^hxxp(s?):\/\//i, "http$1://").replace(/^fxp:\/\//i, "ftp://");
  const v = value.toLowerCase();
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(v);
  let kind: string | null = null;
  if (ipv4 ? ipv4.slice(1).every((n) => Number(n) <= 255) : ipv6(v)) kind = "adresse IP";
  else if (/^[0-9a-f]+$/.test(v) && HASHES[v.length]) kind = HASHES[v.length];
  else if (/^[a-z][a-z0-9+.-]*:\/\/\S+$/.test(v)) kind = "URL";
  else if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/.test(v)) kind = FILE_EXTS.has(v.slice(v.lastIndexOf(".") + 1)) ? "nom de fichier" : "domaine";
  return { value, kind };
}

/**
 * The command palette: every screen, every case and what the screen on display
 * can do, from the keyboard. A pasted indicator is recognized and pivoting on
 * it comes first.
 */
export function Palette({ onClose, onShortcuts, onPassword, onTokens }: { onClose: () => void; onShortcuts: () => void; onPassword: () => void; onTokens: () => void }) {
  const nav = useNavigate();
  const { user, logout } = useAuth();
  const can = useCan();
  const { cases, current } = useWorkspace();
  const [q, setQ] = useState("");
  const [at, setAt] = useState(0);
  const [said, setSaid] = useState("");
  const [busy, setBusy] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);

  // The browser's modal dialog keeps the focus inside, and gives it back on close.
  useLayoutEffect(() => {
    const d = dialog.current!;
    d.showModal();
    input.current!.focus();
    return () => d.close();
  }, []);

  const text = q.trim();
  const base = current ? `/cases/${current.id}` : "";
  const groups: CommandGroup[] = [];
  if (current)
    groups.push({
      title: current.name,
      items: [
        { label: "Détections", icon: "list", keys: ["G", "D"], to: `${base}?tab=findings` },
        { label: "Timeline", icon: "timeline", keys: ["G", "T"], to: `${base}?tab=timeline` },
        { label: "Pivot", icon: "pivot", to: `${base}?tab=pivot` },
        { label: "Valeurs rares", icon: "rare", to: `${base}?tab=rare` },
        { label: "IOC du dossier", icon: "tag", to: `${base}?tab=iocs` },
        { label: "Machines et collectes", icon: "machines", to: `${base}?tab=overview` },
        { label: "Rapport du dossier", icon: "report", hint: "nouvel onglet", href: `/api/cases/${current.id}/report` },
      ],
    });
  for (const s of screens) {
    const g = s.current();
    if (g) groups.push(g);
  }
  groups.push(
    {
      title: "Aller à",
      items: [
        { label: "Tous les dossiers", icon: "cases", keys: ["G", "O"], to: "/cases" },
        { label: "Tableau de bord", to: "/" },
        { label: "Collecteurs", icon: "collector", to: "/collectors" },
        { label: "Bibliothèque d'outils", icon: "collector", to: "/library" },
        { label: "Collectes", icon: "collector", to: "/collections" },
        { label: "Sources et mises à jour", icon: "rules", to: "/sources" },
        { label: "Règles YARA", icon: "rules", to: "/yara" },
        { label: "Règles Sigma", icon: "rules", to: "/sigma" },
        { label: "IOC de la plateforme", icon: "rules", to: "/iocs" },
        { label: "Tâches", icon: "admin", to: "/jobs" },
        can("users.manage") && { label: "Utilisateurs", icon: "admin", to: "/users" },
      ],
    },
    {
      title: "Compte et aide",
      items: [
        { label: "Raccourcis clavier", keys: ["?"], run: onShortcuts },
        user?.has_password && { label: "Changer mon mot de passe", run: onPassword },
        { label: "Jetons d'API…", run: onTokens },
        { label: "Se déconnecter", run: logout },
      ],
    },
  );

  let shown = groups;
  if (text) {
    const needle = plain(text);
    shown = groups.map((g) => ({ ...g, items: g.items.filter((c) => c && plain(c.label).includes(needle)) }));
    const found = (cases ?? []).filter((c) => plain(c.name).includes(needle));
    const byStatus = (a: { status: string }, b: { status: string }) => Number(a.status !== "open") - Number(b.status !== "open");
    shown.push({
      title: "Dossiers",
      items: [...found]
        .sort(byStatus)
        .slice(0, 8)
        .map((c) => ({ label: c.name, icon: "cases", hint: [c.id === current?.id && "ouvert ici", c.status === "closed" && "clos"].filter(Boolean).join(", "), to: `/cases/${c.id}` })),
    });
    if (text.length >= 3) {
      const { value, kind } = recognize(text);
      const enc = encodeURIComponent(value);
      const within = (id: number, name?: string): Command[] => [
        { label: name ? `Pivoter dans « ${name} »` : `Pivoter sur ${value}`, icon: "pivot", to: `/cases/${id}?tab=pivot&q=${enc}` },
        { label: name ? `Surligner dans la timeline de « ${name} »` : "Surligner dans la timeline", icon: "timeline", to: `/cases/${id}?tab=timeline&q=${enc}` },
      ];
      const addIoc = () =>
        api
          .post<{ type: string }>("/iocs", { case_id: current!.id, value })
          .then((r) => `Ajouté aux IOC du dossier (${iocTypeLabel[r.type] ?? r.type}) : ${value}. La recherche est relancée sur ses collectes.`)
          .catch((e) => `IOC non ajouté : ${e?.message ?? e}`);
      const open = (cases ?? []).filter((c) => c.status === "open").slice(0, 4);
      const group: CommandGroup = {
        title: kind ? `Reconnu comme ${kind}` : current ? "Dans ce dossier" : "Dans un dossier",
        items: current
          ? [...within(current.id), kind && can("iocs.write", current.id) && { label: "Ajouter aux IOC du dossier", icon: "tag", run: addIoc, stay: true }]
          : // Only a recognized indicator is offered to every case: plain words are most often a command.
            kind
            ? open.flatMap((c) => within(c.id, c.name).slice(0, 1))
            : [],
        note: !current && kind && !open.length ? "Aucun dossier ouvert où pivoter sur cette valeur." : undefined,
      };
      // What was pasted is an indicator: pivoting comes before any command of the same name.
      if (kind) shown.unshift(group);
      else shown.push(group);
    }
  }
  const visible = shown.map((g) => ({ ...g, items: g.items.filter(Boolean) as Command[] })).filter((g) => g.items.length || g.note);
  const flat = visible.flatMap((g) => g.items);
  const active = Math.min(at, flat.length - 1);

  useEffect(() => {
    list.current?.querySelector("[aria-selected=true]")?.scrollIntoView({ block: "nearest" });
  }, [active, q]);

  const launch = async (c: Command | undefined) => {
    if (!c || busy) return;
    if (c.stay && c.run) {
      setBusy(true);
      setSaid((await c.run()) || "");
      setBusy(false);
      return;
    }
    onClose();
    if (c.to) nav(c.to);
    else if (c.href) window.open(c.href, "_blank", "noopener");
    // Once the palette is gone and the focus back where it was.
    else if (c.run) setTimeout(c.run, 0);
  };

  let n = -1;
  return (
    <dialog
      ref={dialog}
      className="palette"
      aria-label="Palette de commandes"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <input
        ref={input}
        role="combobox"
        aria-expanded="true"
        aria-controls="palette-list"
        aria-activedescendant={flat.length ? `palette-${active}` : undefined}
        aria-label="Commande, dossier ou indicateur"
        placeholder="Commande, dossier, IP, hash…"
        autoComplete="off"
        spellCheck={false}
        value={q}
        onChange={(e) => {
          setQ(e.target.value);
          setAt(0);
          setSaid("");
        }}
        onKeyDown={(e) => {
          const step = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
          if (step && flat.length) setAt((active + step + flat.length) % flat.length);
          else if (e.key === "Enter") void launch(flat[active]);
          else return;
          e.preventDefault();
        }}
      />
      {/* A click on a line leaves the keyboard in the field. */}
      <div className="palette-list" id="palette-list" role="listbox" aria-label="Commandes" ref={list} onMouseDown={(e) => e.preventDefault()}>
        {visible.map((g, gi) => (
          <Fragment key={gi}>
            <div className="palette-group ellipsis">{g.title}</div>
            {g.items.map((c) => {
              const i = ++n;
              return (
                <div
                  key={i}
                  id={`palette-${i}`}
                  role="option"
                  aria-selected={i === active}
                  className="palette-item"
                  onMouseMove={() => i !== active && setAt(i)}
                  onClick={() => void launch(c)}
                >
                  {c.icon ? <Icon n={c.icon} /> : <span className="icon" />}
                  <span className="ellipsis">{c.label}</span>
                  {c.hint && <span className="muted small">{c.hint}</span>}
                  {c.keys && (
                    <span className="palette-keys" aria-hidden="true">
                      {c.keys.map((k) => (
                        <kbd key={k}>{k}</kbd>
                      ))}
                    </span>
                  )}
                </div>
              );
            })}
            {g.note && <div className="palette-note">{g.note}</div>}
          </Fragment>
        ))}
        {!visible.length && <div className="palette-note">Aucune commande ni dossier ne contient « {text} ».</div>}
      </div>
      <div className="palette-said" role="status">
        {busy ? "En cours…" : said}
      </div>
      <div className="palette-foot">
        <span aria-hidden="true">
          <kbd>↑</kbd>
          <kbd>↓</kbd> choisir
        </span>
        <span aria-hidden="true">
          <kbd>↵</kbd> lancer
        </span>
        <span aria-hidden="true">
          <kbd>Échap</kbd> fermer
        </span>
      </div>
    </dialog>
  );
}

const SHORTCUTS: [string, [string[], string][]][] = [
  [
    "Partout",
    [
      [[MOD, "K"], "Palette : commandes, dossiers, pivot sur une IP, un domaine ou un hash collé"],
      [["G", "D"], "Détections du dossier"],
      [["G", "T"], "Timeline du dossier"],
      [["G", "O"], "Tous les dossiers"],
      [["?"], "Cette aide"],
    ],
  ],
  [
    "Listes",
    [
      [["J", "K"], "Ligne suivante, précédente (ou les flèches)"],
      [["/"], "Rechercher"],
      [["Entrée"], "Ouvrir le détail, sur un écran étroit"],
      [["Échap"], "Fermer le détail, vider la sélection"],
    ],
  ],
  [
    "Détections",
    [
      [["V"], "Vrai positif"],
      [["F"], "Faux positif"],
      [["B"], "Bénin"],
      [["E"], "En cours"],
      [["Z"], "Annuler le dernier tri"],
      [["X"], "Sélectionner la ligne"],
      [["A"], "Attribuer à un analyste"],
      [["M"], "Masquer la règle"],
      [["T"], "Voir dans la timeline"],
      [["P"], "Pivoter sur la cible"],
    ],
  ],
  [
    "Timeline",
    [
      [["N"], "Occurrence suivante du texte cherché"],
      [["Maj", "N"], "Occurrence précédente"],
      [["I"], "Afficher ou replier le détail"],
    ],
  ],
];

/** Every key of the app on one page. */
export function ShortcutsDialog({ onClose }: { onClose: () => void }) {
  return (
    <Modal title="Raccourcis clavier" onClose={onClose}>
      <div className="shortcuts">
        {SHORTCUTS.map(([title, rows]) => (
          <section key={title}>
            <h3>{title}</h3>
            <dl>
              {rows.map(([keys, label]) => (
                <div key={label}>
                  <dt>
                    {keys.map((k) => (
                      <kbd key={k}>{k}</kbd>
                    ))}
                  </dt>
                  <dd>{label}</dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
    </Modal>
  );
}

/**
 * The keys that work on every screen: the palette, the help, and G followed
 * by the letter of a place. Listened to before the screens, whose T and D mean
 * something else.
 */
export function useGlobalKeys({ onPalette, onShortcuts }: { onPalette: () => void; onShortcuts: () => void }) {
  const nav = useNavigate();
  const { current } = useWorkspace();
  const latest = useRef({ onPalette, onShortcuts, nav, current });
  latest.current = { onPalette, onShortcuts, nav, current };
  useEffect(() => {
    let g = 0;
    const h = (e: KeyboardEvent) => {
      const { onPalette, onShortcuts, nav, current } = latest.current;
      const k = e.key.length === 1 ? e.key.toLowerCase() : e.key;
      if (k === "k" && (onMac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey) && !e.altKey && !e.shiftKey) {
        e.preventDefault();
        e.stopPropagation();
        // Not over a dialog or an open menu: what was being done there comes first.
        if (!document.querySelector("dialog[open]:not(.palette), [role=menu]")) onPalette();
        return;
      }
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
      if ((e.target as HTMLElement).closest("input:not([type=checkbox]), select, textarea, dialog, [role=menu], [contenteditable]")) {
        g = 0;
        return;
      }
      const after = g && Date.now() - g < 1000;
      g = 0;
      const places: Record<string, string | null> = {
        d: current && `/cases/${current.id}?tab=findings`,
        t: current && `/cases/${current.id}?tab=timeline`,
        o: "/cases",
      };
      const to = after ? places[k] : null;
      if (to) {
        e.preventDefault();
        e.stopPropagation();
        nav(to);
      } else if (k === "g" && !e.repeat) g = Date.now();
      else if (k === "?") {
        e.preventDefault();
        onShortcuts();
      }
    };
    window.addEventListener("keydown", h, true);
    return () => window.removeEventListener("keydown", h, true);
  }, []);
}
