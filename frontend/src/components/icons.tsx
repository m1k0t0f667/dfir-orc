import { ReactNode } from "react";

// 16 px line icons, drawn for this app: one stroke width, currentColor.
const paths = {
  list: <path d="M3 4h10M3 8h10M3 12h6" />,
  timeline: <path d="M2.5 13h11M4.5 13V8M8 13V3.5M11.5 13v-7" />,
  pivot: (
    <>
      <circle cx="8" cy="8" r="4.5" />
      <path d="M8 1.5v4M8 10.5v4M1.5 8h4M10.5 8h4" />
    </>
  ),
  rare: (
    <>
      <circle cx="4" cy="11" r="1.3" />
      <circle cx="8" cy="11" r="1.3" />
      <circle cx="12" cy="11" r="1.3" />
      <circle cx="12" cy="4.5" r="1.3" />
    </>
  ),
  tag: (
    <>
      <path d="M2.5 8.2V3.4c0-.5.4-.9.9-.9h4.8l5.3 5.3-5.7 5.7z" />
      <circle cx="5.6" cy="5.6" r=".6" />
    </>
  ),
  machines: (
    <>
      <rect x="2.5" y="3" width="11" height="4" rx="1" />
      <rect x="2.5" y="9" width="11" height="4" rx="1" />
      <path d="M5 5h.01M5 11h.01" />
    </>
  ),
  report: (
    <>
      <path d="M4 2.5h5l3 3v8H4z" />
      <path d="M6 8h4M6 10.5h4" />
    </>
  ),
  cases: <path d="M2.5 4.5c0-.6.4-1 1-1h3l1.3 1.5h4.7c.6 0 1 .4 1 1v6c0 .6-.4 1-1 1h-9c-.6 0-1-.4-1-1z" />,
  collector: (
    <>
      <path d="m8 2 5.5 2.8v6.4L8 14l-5.5-2.8V4.8z" />
      <path d="M2.5 4.8 8 7.7l5.5-2.9M8 7.7V14" />
    </>
  ),
  rules: (
    <>
      <path d="M3 3.5h7M3 8h10M3 12.5h5" />
      <path d="m11 12.5 1.2 1.2L14.5 11" />
    </>
  ),
  admin: (
    <>
      <path d="M2.5 5h5M11.5 5h2M2.5 11h2M8.5 11h5" />
      <circle cx="9.5" cy="5" r="1.8" />
      <circle cx="6.5" cy="11" r="1.8" />
    </>
  ),
  select: <path d="m5.5 6.5 2.5-2.5 2.5 2.5M5.5 9.5 8 12l2.5-2.5" />,
  up: <path d="M8 12.5v-9M4.5 7 8 3.5 11.5 7" />,
  down: <path d="M8 3.5v9M4.5 9 8 12.5 11.5 9" />,
  back: <path d="M10 3.5 5.5 8l4.5 4.5" />,
  close: <path d="m4.5 4.5 7 7M11.5 4.5l-7 7" />,
  check: <path d="m3.5 8.5 3 3 6-7" />,
  trash: <path d="M3 4.5h10M6.5 4.5v-2h3v2M4.5 4.5l.6 8.5h5.8l.6-8.5M6.8 7v3.5M9.2 7v3.5" />,
  more: <path d="M4 8h.01M8 8h.01M12 8h.01" strokeWidth="2" />,
  menu: <path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11" />,
  activity: <path d="M1.5 8.5h3l2-5 3 9 2-4h3" />,
  search: (
    <>
      <circle cx="7" cy="7" r="4.2" />
      <path d="m10.2 10.2 3.3 3.3" />
    </>
  ),
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof paths;

/** Decorative: the control that holds it carries the name. */
export function Icon({ n }: { n: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 16 16" aria-hidden="true">
      {paths[n]}
    </svg>
  );
}
