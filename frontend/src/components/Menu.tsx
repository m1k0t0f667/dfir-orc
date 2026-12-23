import { KeyboardEvent, ReactNode, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router-dom";
import { Icon, IconName } from "./icons";

export type MenuItem =
  | "separator"
  | {
      label: string;
      icon?: IconName;
      checked?: boolean;
      danger?: boolean;
      /** Page of the app. */
      to?: string;
      /** Plain link: API download or a page outside the router. */
      href?: string;
      newTab?: boolean;
      /** The link saves a file. */
      download?: boolean;
      /** Why the item cannot be chosen now: it stays in the menu, greyed, and says it. */
      disabled?: string;
      onSelect?: () => void;
    };

/**
 * Button opening a menu. The menu lives in <body>, so panels that clip their
 * content do not cut it, and it opens from the button (transform-origin).
 */
export function Menu({
  items,
  children,
  label,
  className = "ghost icon-btn",
  align = "end",
  id,
}: {
  items: MenuItem[];
  children: ReactNode;
  label: string;
  className?: string;
  align?: "start" | "end";
  /** Of the button, for a shortcut that opens the menu. */
  id?: string;
}) {
  const nav = useNavigate();
  const trigger = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const [rect, setRect] = useState<DOMRect | null>(null);
  const open = rect !== null;
  const close = (refocus = true) => {
    setRect(null);
    if (refocus) trigger.current?.focus();
  };

  useLayoutEffect(() => {
    const el = menu.current;
    if (!rect || !el) return;
    const below = rect.bottom + 4 + el.offsetHeight <= window.innerHeight - 8;
    const left = align === "end" ? rect.right - el.offsetWidth : rect.left;
    el.style.left = `${Math.max(8, Math.min(left, window.innerWidth - el.offsetWidth - 8))}px`;
    el.style.top = `${Math.max(8, below ? rect.bottom + 4 : rect.top - 4 - el.offsetHeight)}px`;
    el.style.transformOrigin = `${below ? "top" : "bottom"} ${align === "end" ? "right" : "left"}`;
    (el.querySelector<HTMLElement>("[aria-checked=true]") ?? el.querySelector<HTMLElement>("[role^=menuitem]"))?.focus();
  }, [rect, align]);

  useEffect(() => {
    if (!open) return;
    const outside = (e: PointerEvent) => {
      const t = e.target as Node;
      if (!menu.current?.contains(t) && !trigger.current?.contains(t)) close(false);
    };
    const dismiss = () => close(false);
    window.addEventListener("pointerdown", outside);
    window.addEventListener("resize", dismiss);
    return () => {
      window.removeEventListener("pointerdown", outside);
      window.removeEventListener("resize", dismiss);
    };
  }, [open]);

  const onKey = (e: KeyboardEvent) => {
    // The page's own shortcuts stay quiet while a menu is open.
    e.stopPropagation();
    if (e.key === "Escape" || e.key === "Tab") {
      e.preventDefault();
      return close();
    }
    const all = [...(menu.current?.querySelectorAll<HTMLElement>("[role^=menuitem]") ?? [])];
    const at = all.indexOf(document.activeElement as HTMLElement);
    const go: Record<string, number> = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: all.length - 1 };
    if (e.key in go) {
      e.preventDefault();
      all[(go[e.key] + all.length) % all.length]?.focus();
    }
  };

  return (
    <>
      <button
        ref={trigger}
        id={id}
        type="button"
        className={className}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={label}
        title={label}
        onClick={() => (open ? close() : setRect(trigger.current!.getBoundingClientRect()))}
      >
        {children}
      </button>
      {open &&
        createPortal(
          <div ref={menu} className="menu" role="menu" aria-label={label} onKeyDown={onKey}>
            {items.map((it, i) => {
              if (it === "separator") return <hr key={i} />;
              const body = (
                <>
                  {it.icon && <Icon n={it.icon} />}
                  <span>
                    {it.label}
                    {it.disabled && <small>{it.disabled}</small>}
                  </span>
                  {it.checked && <Icon n="check" />}
                </>
              );
              const props = {
                className: `menu-item${it.danger ? " danger" : ""}`,
                role: it.checked === undefined ? "menuitem" : "menuitemradio",
                "aria-checked": it.checked,
                tabIndex: -1,
                "aria-disabled": it.disabled ? true : undefined,
              };
              if (it.href && !it.disabled)
                return (
                  <a
                    key={i}
                    {...props}
                    href={it.href}
                    target={it.newTab ? "_blank" : undefined}
                    rel={it.newTab ? "noopener" : undefined}
                    download={it.download}
                    onClick={() => close()}
                  >
                    {body}
                  </a>
                );
              return (
                <button
                  key={i}
                  type="button"
                  {...props}
                  onClick={() => {
                    if (it.disabled) return;
                    close();
                    if (it.to) nav(it.to);
                    it.onSelect?.();
                  }}
                >
                  {body}
                </button>
              );
            })}
          </div>,
          document.body,
        )}
    </>
  );
}

/** The "…" that ends a row: what is done less often, and last what removes. Nothing when the row has no such action. */
export function RowMenu({ label, items }: { label: string; items: (MenuItem | false | null | undefined | "")[] }) {
  const shown = (items.filter(Boolean) as MenuItem[]).filter((it, i, all) => it !== "separator" || (i > 0 && i < all.length - 1 && all[i - 1] !== "separator"));
  if (!shown.length) return null;
  return (
    <Menu label={label} items={shown}>
      <Icon n="more" />
    </Menu>
  );
}
