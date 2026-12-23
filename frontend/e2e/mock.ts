import { Page, Route } from "@playwright/test";
import { CASE_PERMS } from "../src/types";
import type { Case, Collection, Deletion, Finding, Member, RuleSummary, Severity, TriageStatus, Perm } from "../src/types";
import type { ActivityFeed } from "../src/components/Activity";
import type { MemExtract } from "../src/components/MemExtracts";
import { Platform, answerPlatform, seedPlatform } from "./platform";

// A stand-in for the API, in the browser: same routes, same filters and same
// triage rules as backend/internal/api/findings.go, on made-up data only
// (.example domains, RFC 5737 addresses).

const HOSTS = ["SRV-IIS01", "PC-COMPTA-07", "SRV-DC01", "SRV-FIC02", "web-prod-02.ateliers-morvan.example"];

type Seed = [Severity, string, string, number, number[], string, string, string, TriageStatus?];
const SEEDS: Seed[] = [
  ["critical", "yara", "Web shell ASPX créé sous inetpub", 2, [0], "2026-12-03T21:47:12Z", "2026-12-03T21:52:40Z", "C:\\inetpub\\wwwroot\\intranet\\uploads\\img_0412.aspx"],
  ["critical", "hayabusa", "Shadow Copies Deletion Using Operating Systems Utilities", 3, [3, 2], "2026-12-04T02:11:08Z", "2026-12-04T02:11:31Z", "vssadmin.exe"],
  ["critical", "chainsaw", "LSASS Process Memory Access via Comsvcs", 1, [2], "2026-12-04T00:38:55Z", "2026-12-04T00:38:55Z", "rundll32.exe → lsass.exe"],
  ["critical", "ioc", "IOC : 203.0.113.47", 41, [0, 1, 4], "2026-12-03T21:44:03Z", "2026-12-04T02:20:17Z", "203.0.113.47:443"],
  ["high", "hayabusa", "Suspicious Encoded PowerShell Command Line", 7, [0, 1], "2026-12-03T22:03:19Z", "2026-12-04T00:12:44Z", "powershell.exe -nop -w hidden -enc …"],
  ["high", "hayabusa", "PsExec Service Installation", 4, [1, 2, 3], "2026-12-04T00:31:02Z", "2026-12-04T01:58:49Z", "PSEXESVC"],
  ["high", "chainsaw", "Security Eventlog Cleared", 2, [2, 3], "2026-12-04T02:24:10Z", "2026-12-04T02:24:58Z", "Security"],
  ["high", "hayabusa", "External Remote RDP Logon from Public IP", 1, [1], "2026-12-03T23:40:27Z", "2026-12-03T23:40:27Z", "MORVAN\\svc_sauvegarde depuis 198.51.100.23", "in_progress"],
  ["high", "memory", "Process injecté : exécutable PE en mémoire privée", 1, [1], "2026-12-04T00:12:51Z", "2026-12-04T00:12:51Z", "explorer.exe (PID 4812)"],
  ["medium", "hayabusa", "Scheduled Task Creation From Potential Suspicious Parent Process With A Rather Long Community Title", 2, [1], "2026-12-03T22:09:33Z", "2026-12-03T22:09:34Z", "\\Microsoft\\Windows\\UpdateOrchestrator\\MajCompta"],
  ["medium", "chainsaw", "Rclone Execution via Command Line", 6, [3], "2026-12-04T01:02:16Z", "2026-12-04T01:49:03Z", "C:\\ProgramData\\svc\\rclone.exe copy D:\\Partages"],
  ["medium", "linuxlogs", "Force brute SSH : échecs répétés", 318, [4], "2026-12-02T04:12:00Z", "2026-12-03T19:58:41Z", "sshd : root depuis 203.0.113.0/24"],
  ["medium", "weblogs", "Suspicious User-Agent", 60, [0, 4], "2026-12-03T20:58:04Z", "2026-12-03T21:46:55Z", "GET /intranet/uploads/"],
  ["medium", "weblogs", "Module IIS hors des emplacements attendus", 1, [0], "2026-12-03T22:31:00Z", "2026-12-03T22:31:00Z", "applicationHost.config"],
  ["low", "hayabusa", "Local User Creation", 1, [2], "2026-12-04T00:44:12Z", "2026-12-04T00:44:12Z", "MORVAN\\support_2"],
  ["low", "chainsaw", "Net.exe Execution", 38, [1, 2, 3], "2026-12-03T22:15:40Z", "2026-12-04T01:12:09Z", "net.exe"],
  ["low", "linuxlogs", "Sudo Command Execution", 94, [4], "2026-12-01T07:02:11Z", "2026-12-04T06:30:00Z", "/usr/bin/systemctl"],
];
const ORDER: Severity[] = ["critical", "high", "medium", "low", "informational"];
const USERS = ["c.martel", "l.nguyen", "s.okafor"];

function seedFindings(): Finding[] {
  let id = 0;
  return SEEDS.flatMap(([severity, engine, rule, n, hosts, first, last, target, status]) =>
    Array.from({ length: n }, (_, i): Finding => {
      const h = hosts[i % hosts.length];
      const [a, b] = [Date.parse(first), Date.parse(last)];
      return {
        id: ++id,
        collection_id: 11 + h,
        collection_name: `${HOSTS[h]}_2026-12-04`,
        collection_host: HOSTS[h],
        engine,
        ts: new Date(n > 1 ? a + ((b - a) * i) / (n - 1) : a).toISOString(),
        severity,
        rule_title: rule,
        rule_id: `regle-${engine}-${n}`,
        host: HOSTS[h],
        target,
        data: { Computer: HOSTS[h], Details: { Target: target, User: "MORVAN\\support_2" }, Tags: ["attack.t1003", "attack.credential_access"] },
        fingerprint: `f${id}`,
        triage_status: status ?? "new",
        triage_note: "",
        assignee_id: null,
        assignee: "",
        triage_updated_at: null,
        triage_updated_by: "",
      };
    }),
  );
}

export type MockEvent = { id: number; ts: string | null; artifact: string; message: string; data: unknown; collection_id: number; collection_name: string; hostname: string };

/**
 * Events of the case: quiet stretches between bursts, more events than the
 * merged timeline can be paged through, and five that carry the attacker's
 * address, the last one beyond that depth.
 */
function seedEvents(): MockEvent[] {
  const NOISE: [string, (i: number) => string, (i: number) => object][] = [
    ["EVTX Security", (i) => `4624 Ouverture de session réseau de MORVAN\\svc_sauvegarde depuis 192.0.2.${i % 200}`, (i) => ({ EventID: 4624, LogonType: 3, IpAddress: `192.0.2.${i % 200}`, TargetUserName: "svc_sauvegarde" })],
    ["NTFS $MFT", (i) => `Fichier modifié C:\\Windows\\Temp\\tmp${i}.dat`, (i) => ({ path: `C:\\Windows\\Temp\\tmp${i}.dat`, size: 4096 + i })],
    ["Prefetch", (i) => `Exécution de SVCHOST.EXE (${(i % 40) + 1} lancements)`, (i) => ({ executable: "SVCHOST.EXE", run_count: (i % 40) + 1 })],
  ];
  // [start, seconds between events, how many]
  const BURSTS: [string, number, number][] = [
    ["2026-12-03T20:00:00Z", 5, 600],
    ["2026-12-03T21:40:00Z", 2, 1500],
    ["2026-12-03T23:42:00Z", 10, 280],
    ["2026-12-04T00:30:00Z", 1, 9000],
  ];
  const STORY: [string, number, string, string, object][] = [
    ["2026-12-03T21:44:03Z", 0, "IIS W3SVC1", "POST /intranet/uploads/img_0412.aspx 200 depuis 203.0.113.47", { c_ip: "203.0.113.47", cs_method: "POST", cs_uri_stem: "/intranet/uploads/img_0412.aspx", sc_status: 200, cs_host: "intranet.ateliers-morvan.example" }],
    ["2026-12-03T21:47:12Z", 0, "IIS W3SVC1", "GET /intranet/uploads/img_0412.aspx?c=whoami 200 depuis 203.0.113.47", { c_ip: "203.0.113.47", cs_method: "GET", cs_uri_stem: "/intranet/uploads/img_0412.aspx", sc_status: 200 }],
    ["2026-12-03T22:03:19Z", 0, "EVTX Sysmon", "3 Connexion sortante de powershell.exe vers 203.0.113.47:443", { EventID: 3, Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", DestinationIp: "203.0.113.47", DestinationPort: 443 }],
    ["2026-12-04T02:20:17Z", 4, "auth.log", "sshd : session ouverte pour root depuis 203.0.113.47", { process: "sshd", user: "root", src: "203.0.113.47" }],
    ["2026-12-04T02:55:00Z", 3, "EVTX Sysmon", "3 Connexion sortante de rclone.exe vers 203.0.113.47:443", { EventID: 3, Image: "C:\\ProgramData\\svc\\rclone.exe", DestinationIp: "203.0.113.47", DestinationPort: 443 }],
  ];
  const out: Omit<MockEvent, "id">[] = [];
  const on = (h: number) => ({ collection_id: 11 + h, collection_name: `${HOSTS[h]}_2026-12-04`, hostname: HOSTS[h] });
  let n = 0;
  for (const [start, step, count] of BURSTS)
    for (let i = 0; i < count; i++, n++) {
      const [artifact, message, data] = NOISE[n % NOISE.length];
      // Half a second off the story, so that no two events share an instant.
      out.push({ ts: new Date(Date.parse(start) + i * step * 1000 + 500).toISOString(), artifact, message: message(n), data: data(n), ...on(n % 4) });
    }
  for (const [ts, h, artifact, message, data] of STORY) out.push({ ts: new Date(ts).toISOString(), artifact, message, data, ...on(h) });
  out.push({ ts: null, artifact: "Autoruns", message: "Service MajCompta sans date d'installation", data: { name: "MajCompta" }, ...on(1) });
  return out.sort((a, b) => (a.ts ?? "9").localeCompare(b.ts ?? "9")).map((e, i) => ({ id: i + 1, ...e }));
}

function seedActivity(): ActivityFeed {
  const ago = (min: number) => new Date(Date.now() - min * 60000).toISOString();
  const morvan = { case_id: 1, case_name: "INC-2026-058 — Rançongiciel, Ateliers Morvan" };
  const roussel = { case_id: 2, case_name: "INC-2026-061 — Messagerie compromise, cabinet Roussel" };
  return {
    waiting: [{ kind: "collection.protected", status: "waiting", ...morvan, collection_id: 13, collection: "SRV-DC01_2026-12-04", hostname: "SRV-DC01", archives: ["GetThis_Protected.7z"], created_at: ago(7) }],
    running: [
      { kind: "analysis.run", status: "running", job_id: 41, ...roussel, collection_id: 21, collection: "PC-DIR-03", hostname: "PC-DIR-03", engine: "hayabusa", created_at: ago(3), started_at: ago(2) },
      { kind: "collection.ingest", status: "queued", job_id: 42, ...roussel, collection_id: 22, collection: "MAIL-01", hostname: "", created_at: ago(1) },
    ],
    done: [
      { kind: "sources.update", status: "failed", job_id: 40, source: "sigma", error: "dépôt injoignable", created_at: ago(9), started_at: ago(9), finished_at: ago(8) },
      { kind: "analysis.run", status: "done", job_id: 39, ...morvan, collection_id: 14, collection: "SRV-FIC02_2026-12-04", hostname: "SRV-FIC02", engine: "yara", created_at: ago(15), started_at: ago(14), finished_at: ago(12) },
    ],
  };
}

export interface Mock {
  findings: Finding[];
  cases: Case[];
  collections: Collection[];
  /** Events of the first case, oldest first, those without a date last. */
  events: MockEvent[];
  /** What GET /activity answers. */
  activity: ActivityFeed;
  /** Extractions from memory images, newest first. */
  extracts: MemExtract[];
  /** Collectors, sources, rules and accounts. */
  platform: Platform;
  /** What GET /cases/N/inventory answers. */
  inventory: Record<string, number | boolean>;
  /** The deletion asked by DELETE /cases/N; a test moves it forward. */
  deletion: Deletion | null;
  /** Bodies sent by the page, in order. */
  sent: { method: string; path: string; body: any }[];
  /** Milliseconds to hold the answer to a request. */
  delay: (url: URL) => number;
  fail: (url: URL) => boolean;
}

const seedInventory = () => ({
  collections: 5,
  archive_bytes: 3.55e9,
  events: 3600889,
  findings: 1735,
  triaged: 212,
  suppressions: 2,
  iocs: 12,
  collectors: 3,
  members: 3,
  running: 1,
  database_bytes: 8.2e9,
  disk_bytes: 6.14e10,
  disk_files: 418220,
  disk_partial: false,
});

// Permissions of the built-in roles (backend/internal/auth/perms.go).
const viewer: Perm[] = ["case.read"];
const analyst: Perm[] = [
  ...viewer,
  "case.update",
  "collections.write",
  "collectors.write",
  "evidence.download",
  "findings.triage",
  "iocs.write",
  "cases.create",
  "library.write",
  "deletions.manage",
];
const admin: Perm[] = [
  ...analyst,
  "case.delete",
  "case.audit",
  "case.members",
  "cases.admin",
  "library.tools",
  "global.write",
  "cases.purge",
  "sources.manage",
  "keys.manage",
  "settings.manage",
  "users.manage",
  "audit.read",
];
const lead: Perm[] = [...analyst, "case.members", "case.audit", "case.delete"];
const builtin: Record<string, Perm[]> = { viewer, analyst, lead, admin };

/** A time as the page sends it: without a zone it is UTC, as the API reads it. */
const utc = (v: string | null) => (!v ? "" : /Z$|[+-]\d\d:\d\d$/.test(v) ? v : `${v}${v.length === 10 ? "T00:00" : ""}Z`);

export async function mockApi(page: Page, role: "admin" | "analyst" | "viewer" = "admin"): Promise<Mock> {
  const events = seedEvents();
  const mock: Mock = { findings: seedFindings(), cases: [], collections: [], events, sent: [], delay: () => 0, fail: () => false, activity: seedActivity(), extracts: [], platform: seedPlatform(), inventory: seedInventory(), deletion: null };
  const MAX_DEPTH = 10000;
  const suppressions: any[] = [];
  const undos: { at: string; before: Finding[] | null }[] = [];
  const tokens: any[] = [];
  const members: Record<number, Member[]> = {};
  const cases: Case[] = [
    ["INC-2026-058 — Rançongiciel, Ateliers Morvan", "open", 5],
    ["INC-2026-061 — Messagerie compromise, cabinet Roussel", "open", 2],
    ["Poste nomade perdu puis retrouvé à la gare de Besançon, vérification avant remise en service", "open", 1],
    ["INC-2026-049 — Hameçonnage ciblé, direction financière", "closed", 4],
  ].map(([name, status, collections], i) => ({
    id: i + 1,
    name: name as string,
    description: i ? "" : "Chiffrement constaté le 4 décembre à 6 h sur le serveur de fichiers.",
    status: status as Case["status"],
    state: "ready" as const,
    state_error: "",
    created_by: "c.martel",
    created_at: "2026-12-04T07:42:00Z",
    collections: collections as number,
    collectors: 2,
    critical: i === 0 ? 47 : 0,
    high: i < 2 ? 3 : 0,
    critical_rules: i === 0 ? 4 : 0,
    high_rules: [4, 2, 0, 0][i],
    to_triage: [16, 3, 0, 0][i],
    machines: collections as number,
    last_activity: new Date(Date.now() - [12, 190, 4 * 1440, 40 * 1440][i] * 60000).toISOString(),
    members: [USERS, USERS.slice(0, 2), [USERS[0]], ["c.martel", "l.nguyen", "s.okafor", "m.perrin", "j.adam"]][i],
    // The role in each case is the role of the account.
    member: true,
    permissions: builtin[role].filter((p) => CASE_PERMS.has(p)),
  }));
  const collections = HOSTS.map((h, i) => ({
    id: 11 + i,
    case_id: 1,
    case_name: cases[0].name,
    name: `${h}_2026-12-04`,
    original_filename: `${h}.zip`,
    format: i === 4 ? "uac" : "orc",
    hostname: h,
    os: i === 4 ? "linux" : "windows",
    status: "ready",
    error: "",
    size: 7.1e8,
    sha256: "",
    uploaded_by: "c.martel",
    created_at: "2026-12-04T09:12:00Z",
    findings: { critical: 2, high: 4, medium: 9, low: 12 },
    events: 412877,
    active_runs: 0,
    runs: [],
  })) as Collection[];
  Object.assign(mock, { cases, collections });

  const select = (path: string, q: URLSearchParams) => {
    const [, kind, id] = path.split("/");
    const sev = q.getAll("severity");
    const status = q.getAll("status");
    const text = (q.get("q") ?? "").toLowerCase();
    const by = q.get("assignee");
    const open = ["new", "in_progress", "true_positive"];
    return mock.findings.filter(
      (f) =>
        (kind === "cases" ? id === "1" : f.collection_id === Number(id)) &&
        (!q.get("collection_id") || f.collection_id === Number(q.get("collection_id"))) &&
        (!sev.length || sev.includes(f.severity)) &&
        (!q.get("engine") || f.engine === q.get("engine")) &&
        (!q.get("rule") || f.rule_title === q.get("rule")) &&
        (!text || [f.rule_title, f.target, f.host, JSON.stringify(f.data)].some((x) => x.toLowerCase().includes(text))) &&
        (!by || (by === "none" ? !f.assignee_id : f.assignee_id === (by === "me" ? 1 : Number(by)))) &&
        (status[0] === "all" || (status.length ? status : open).includes(f.triage_status)),
    );
  };

  const answer = (method: string, path: string, q: URLSearchParams, body: any): unknown => {
    if (path === "/auth/me") return { id: 1, username: USERS[0], role, role_label: role, permissions: builtin[role], has_password: true, sso: false, role_from_groups: false };
    if (path === "/auth/config") return { oidc: null, local: "on" };
    if (path === "/tokens") {
      if (method === "POST") {
        const t = { id: tokens.length + 1, user_id: 1, username: USERS[0], name: body.name, prefix: "dfl_AbCdEf", role: body.role ?? null,
          role_label: body.role ?? null, created_at: "2026-12-16T10:00:00Z", expires_at: "2027-01-15T10:00:00Z", last_used_at: null, expired: false };
        tokens.push(t);
        return { token: "dfl_AbCdEf-secret-montre-une-fois", info: t };
      }
      return { tokens, max_days: 90, roles: [{ name: "viewer", label: "Lecteur" }, { name: "analyst", label: "Analyste" }] };
    }
    if (/^\/tokens\/\d+$/.test(path) && method === "DELETE") {
      tokens.splice(tokens.findIndex((t) => t.id === Number(path.slice(8))), 1);
      return {};
    }
    if (path === "/cases") return cases;
    if (/^\/cases\/\d+$/.test(path)) {
      const id = Number(path.slice(7));
      if (method !== "DELETE") return cases.find((c) => c.id === id);
      // The case is gone from the list at once; its deletion goes on.
      cases.splice(cases.findIndex((c) => c.id === id), 1);
      mock.deletion = { id: 7, kind: "case", target_id: id, status: "queued", step: "", error: "", requested_by: USERS[0], requested_at: new Date().toISOString(), finished_at: null };
      return mock.deletion;
    }
    if (/^\/cases\/\d+\/inventory$/.test(path)) return mock.inventory;
    if (path === "/deletions/7") return mock.deletion ?? undefined;
    if (path === "/collections") return q.get("case_id") && q.get("case_id") !== "1" ? [] : collections;
    if (/^\/collections\/\d+$/.test(path)) {
      const c = collections.find((c) => c.id === Number(path.slice(13)));
      if (c && method === "PATCH" && body.case_id) c.status = "moving";
      return c;
    }
    // PC-COMPTA-07: a short tree, half of it known from its memory image.
    const proc = path.match(/^\/collections\/12\/processes(?:\/(\d+)\/tree)?$/);
    if (proc) {
      const image = "memoire/PC-COMPTA-07.raw";
      const p = (id: number, parent: number | null, pid: number, name: string, sources: string[], children: number, flags: string[] = []) => ({
        id, node: id, parent_node: parent, host: HOSTS[1], pid, ppid: 0, image: `C:\\Windows\\${name}`, name, command_line: name, user: "MORVAN\\c.martel",
        started_at: "2026-12-04T00:12:00Z", ended_at: null, sources, flags, children,
        refs: sources.includes("memory") ? [`Mémoire/Processus (scan) (${image})`] : ["Microsoft-Windows-Sysmon%4Operational.evtx #412"],
      });
      const all = [p(1, null, 700, "services.exe", ["sysmon"], 1), p(2, 1, 4812, "explorer.exe", ["sysmon", "memory"], 1, ["injected"]), p(3, 2, 5120, "powershell.exe", ["memory"], 0)];
      if (!proc[1]) return { run_id: 5, stats: {}, flag_labels: { injected: "Code injecté" }, total: all.length, total_capped: false, items: all, hosts: [HOSTS[1]] };
      const at = Number(proc[1]);
      const node = (x: (typeof all)[0]): object => ({ ...x, kids: all.filter((k) => k.parent_node === x.id).map(node), more: 0 });
      return { ancestors: all.filter((x) => x.id < at), node: node(all[at - 1]), web_requests: [] };
    }
    const mx = path.match(/^\/collections\/(\d+)\/memory\/extracts(?:\/(\d+))?$/);
    if (mx) {
      const list = mock.extracts;
      if (method === "POST") {
        const e: MemExtract = { id: list.length + 1, image: body.image, os: "windows", kind: body.kind, pid: body.pid, process: body.process, status: "queued", files: [], size: 0, requested_by: USERS[0], requested_at: "2026-12-16T10:00:00Z", finished_at: null };
        list.unshift(e);
        return e;
      }
      if (method === "DELETE") return list.splice(list.findIndex((e) => e.id === Number(mx[2])), 1) && {};
      const out = { images: mx[1] === "12" ? [{ file: "memoire/PC-COMPTA-07.raw", os: "windows", kinds: ["exe", "injected", "files"] }] : [], extracts: structuredClone(list) };
      // Each reading moves the work one step: waiting, running, then done.
      for (const e of list) {
        if (e.status === "running") {
          const files = e.kind === "injected" ? [] : [{ name: `${e.pid}.${e.process}.0x7ff6a0000000.dmp`, size: 5_242_880, sha256: "9f2c".repeat(16), source: e.kind === "files" ? "\\Windows\\System32\\ntdll.dll" : undefined }];
          Object.assign(e, { status: "done", finished_at: "2026-12-16T10:01:00Z", files, size: files.reduce((n, f) => n + f.size, 0) });
        } else if (e.status === "queued") e.status = "running";
      }
      return out;
    }
    if (path === "/deletions") return { items: [], orphans: [] };
    if (path === "/users/directory") return USERS.map((username, i) => ({ id: i + 1, username }));
    if (path === "/activity") return mock.activity;
    if (path === "/dashboard")
      return {
        open_cases: 3,
        collections: 5,
        collectors: 2,
        active_jobs: 0,
        severities: { critical: 47, high: 15 },
        top_findings: [{ collection_id: 13, collection: "x", hostname: HOSTS[2], rule: "PsExec Service Installation", engine: "hayabusa", severity: "high", count: 1 }],
        sources: { total: 14, updates_available: 2, errors: 0, not_installed: 0 },
        last_auto_update: "2026-12-15T06:00:00Z",
      };
    const tl = path.match(/^\/(cases|collections)\/(\d+)\/(timeline\/density|timeline|artifacts)$/);
    if (tl) {
      // Same filters as eventFilters in backend/internal/api/casesearch.go.
      const one = tl[1] === "collections" ? Number(tl[2]) : Number(q.get("collection_id") ?? 0);
      const mine = events.filter((e) => (tl[1] === "cases" ? tl[2] === "1" : true) && (!one || e.collection_id === one));
      if (tl[3] === "artifacts") {
        const by = new Map<string, { artifact: string; count: number; hosts: number; dated: number }>();
        for (const e of mine) {
          const a = by.get(e.artifact) ?? { artifact: e.artifact, count: 0, hosts: 1, dated: 0 };
          a.count++;
          by.set(e.artifact, a);
        }
        return [...by.values()].sort((a, b) => a.artifact.localeCompare(b.artifact));
      }
      const [arts, text] = [q.getAll("artifact"), (q.get("q") ?? "").trim().toLowerCase()];
      const [from, to] = [Date.parse(utc(q.get("from"))), Date.parse(utc(q.get("to")))];
      if (tl[3] === "timeline/density") {
        // As backend/internal/api/density.go: every machine of the scope, whatever the other filters.
        const shown = collections.filter((c) => tl[1] === "cases" || c.id === Number(tl[2]));
        const dated = mine.filter((e) => e.ts !== null).map((e) => ({ id: e.collection_id, t: Date.parse(e.ts!) }));
        // With no period, what the events span, 1/200 of each machine left out at both ends.
        const ends = shown.flatMap((c) => {
          const ts = dated.filter((e) => e.id === c.id).map((e) => e.t);
          const k = Math.floor(ts.length / 200);
          return ts.length ? [[ts[k], ts[ts.length - 1 - k]]] : [];
        });
        if (!ends.length) return { from: null, to: null, buckets: 0, step_seconds: 0, hosts: shown.map((c) => ({ collection_id: c.id, collection_name: c.name, hostname: c.hostname, total: 0, counts: [], critical: [], high: [] })) };
        const lo = isNaN(from) ? Math.min(...ends.map((e) => e[0])) : from;
        let hi = isNaN(to) ? Math.max(...ends.map((e) => e[1])) : to;
        if (hi <= lo) hi = lo + 3600e3;
        const n = 120;
        const step = Math.ceil((hi - lo) / n);
        const slot = (t: number) => Math.min(Math.floor((t - lo) / step), n - 1);
        return {
          from: new Date(lo).toISOString(),
          to: new Date(hi).toISOString(),
          buckets: n,
          step_seconds: step / 1000,
          hosts: shown.map((c) => {
            const counts = Array<number>(n).fill(0);
            for (const e of dated) if (e.id === c.id && e.t >= lo && e.t <= hi) counts[slot(e.t)]++;
            const marks = (sev: Severity) => [
              ...new Set(
                mock.findings
                  .filter((f) => f.collection_id === c.id && f.severity === sev && ["new", "in_progress", "true_positive"].includes(f.triage_status) && f.ts)
                  .map((f) => Date.parse(f.ts!))
                  .filter((t) => t >= lo && t <= hi)
                  .map(slot),
              ),
            ];
            return { collection_id: c.id, collection_name: c.name, hostname: c.hostname, total: counts.reduce((a, b) => a + b, 0), counts, critical: marks("critical"), high: marks("high") };
          }),
        };
      }
      const hit = mine.filter(
        (e) =>
          (!arts.length || arts.includes(e.artifact)) &&
          (!text || e.message.toLowerCase().includes(text)) &&
          (isNaN(from) || (e.ts !== null && Date.parse(e.ts) >= from)) &&
          (isNaN(to) || (e.ts !== null && Date.parse(e.ts) <= to)) &&
          (q.get("dated") !== "1" || e.ts !== null),
      );
      if (q.get("order") === "desc") hit.sort((a, b) => (a.ts === null ? 1 : b.ts === null ? -1 : b.ts.localeCompare(a.ts) || b.id - a.id));
      const [limit, offset] = [Number(q.get("limit") ?? 200), Number(q.get("offset") ?? 0)];
      if (tl[1] === "collections") return { total: hit.length, total_capped: false, items: hit.slice(offset, offset + limit).map(({ id, ts, artifact, message, data }) => ({ id, ts, artifact, message, data })) };
      // The merged timeline is not read past its depth: the last page is cut short, the next one refused.
      if (offset >= MAX_DEPTH) return undefined;
      return { total: hit.length, total_capped: false, max_depth: MAX_DEPTH, items: hit.slice(offset, Math.min(offset + limit, MAX_DEPTH)) };
    }
    if (/^\/cases\/\d+\/search$/.test(path)) {
      const text = (q.get("q") ?? "").toLowerCase();
      return {
        query: q.get("q"),
        type: /^[\d.]+$/.test(text) ? "ip" : "string",
        hosts: collections.map((c) => {
          const found = events.filter((e) => e.collection_id === c.id && e.ts && e.message.toLowerCase().includes(text)).map((e) => e.ts!);
          return { collection_id: c.id, collection_name: c.name, hostname: c.hostname, events: found.length, events_first: found[0] ?? null, events_last: found.at(-1) ?? null, findings: 0, findings_first: null, findings_last: null };
        }),
      };
    }
    if (path === "/iocs" && method === "POST") return { id: 1, type: /^[\d.]+$/.test(body.value) ? "ip" : "string", value: body.value };
    if (path.endsWith("/findings/summary")) {
      const groups = new Map<string, RuleSummary>();
      const hosts = new Map<string, Set<number>>();
      for (const f of select(path, q)) {
        const k = [f.rule_title, f.engine, f.severity].join("|");
        const g = groups.get(k) ?? { rule: f.rule_title, engine: f.engine, severity: f.severity, count: 0, open: 0, hosts: 0, first: f.ts, last: f.ts };
        g.count++;
        g.first = f.ts! < g.first! ? f.ts : g.first;
        g.last = f.ts! > g.last! ? f.ts : g.last;
        g.hosts = (hosts.get(k) ?? hosts.set(k, new Set()).get(k)!).add(f.collection_id).size;
        groups.set(k, g);
      }
      return [...groups.values()].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
    }
    if (path === "/findings/triage") {
      // Finding numbers are only unique within a case.
      if (body.finding_ids && !body.case_id && !body.collection_id) return undefined;
      // A rule gives the findings its filter keeps: the ones the list counts.
      const only = body.rule?.filter ?? {};
      const text = (only.q ?? "").toLowerCase();
      const hit = mock.findings.filter((f) =>
        body.finding_ids
          ? body.finding_ids.includes(f.id)
          : f.rule_title === body.rule.rule_title &&
            f.engine === body.rule.engine &&
            (body.rule.case_id === 1 || f.collection_id === body.rule.collection_id) &&
            (!body.rule.severity || f.severity === body.rule.severity) &&
            (!only.status?.length || only.status[0] === "all" || only.status.includes(f.triage_status)) &&
            (!only.collection_ids?.length || only.collection_ids.includes(f.collection_id)) &&
            (!text || [f.rule_title, f.target, f.host, JSON.stringify(f.data)].some((x) => x.toLowerCase().includes(text))) &&
            (!only.assignee || (only.assignee === "none" ? !f.assignee_id : f.assignee_id === (only.assignee === "me" ? 1 : Number(only.assignee)))),
      );
      if (!hit.length) return { updated: 0 };
      const at = new Date(Date.parse("2026-12-15T10:00:00Z") + undos.length * 1000).toISOString();
      undos.push({ at, before: hit.map((f) => ({ ...f })) });
      for (const f of hit) {
        if (body.status) f.triage_status = body.status;
        if (body.note !== undefined) f.triage_note = body.note;
        if (body.assignee_id !== undefined) [f.assignee_id, f.assignee] = [body.assignee_id || null, USERS[body.assignee_id - 1] ?? ""];
        f.triage_updated_at = at;
        f.triage_updated_by = USERS[0];
      }
      return { updated: hit.length, undo_id: undos.length };
    }
    if (path === "/findings/triage/undo") {
      // Once, and only for the findings nobody triaged again since.
      const u = undos[body.undo_id - 1];
      if (!u?.before) return undefined;
      let restored = 0;
      for (const old of u.before) {
        const f = mock.findings.find((x) => x.id === old.id)!;
        if (f.triage_updated_at !== u.at) continue;
        Object.assign(f, old);
        restored++;
      }
      const skipped = u.before.length - restored;
      u.before = null;
      return { restored, skipped };
    }
    if (path.endsWith("/findings")) {
      const items = select(path, q);
      items.sort((a, b) =>
        q.get("sort") === "time"
          ? a.ts!.localeCompare(b.ts!)
          : ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.ts!.localeCompare(a.ts!),
      );
      const [limit, offset] = [Number(q.get("limit") ?? 100), Number(q.get("offset") ?? 0)];
      return { total: items.length, items: items.slice(offset, offset + limit) };
    }
    const mem = path.match(/^\/cases\/(\d+)\/(members|join)(?:\/(\d+))?$/);
    if (mem) {
      const c = cases.find((x) => x.id === Number(mem[1]))!;
      const list = (members[c.id] ??= [{ user_id: 1, username: USERS[0], disabled: false, role, role_label: role, added_by: "", added_at: "2026-12-04T07:42:00Z" }]);
      if (mem[2] === "join") {
        c.member = true;
        c.permissions = builtin.lead;
        return c;
      }
      if (method === "GET")
        return { members: list, roles: c.permissions.includes("case.members") ? [{ name: "viewer", label: "Lecteur", description: "" }, { name: "analyst", label: "Analyste", description: "" }] : [] };
      if (method === "POST") list.push({ user_id: body.user_id, username: USERS[body.user_id - 1], disabled: false, role: body.role, role_label: body.role, added_by: USERS[0], added_at: "2026-12-16T10:00:00Z" });
      if (method === "PATCH") Object.assign(list.find((m) => m.user_id === Number(mem[3]))!, { role: body.role, role_label: body.role });
      if (method === "DELETE") list.splice(list.findIndex((m) => m.user_id === Number(mem[3])), 1);
      return {};
    }
    if (path === "/suppressions") {
      if (method === "GET") return suppressions;
      const id = suppressions.length + 1;
      const hit = mock.findings.filter((f) => f.rule_title === body.rule_title && f.engine === body.engine && f.triage_status === "new");
      for (const f of hit) f.triage_status = "suppressed";
      suppressions.push({ ...body, id, case_name: cases[0].name, created_by: USERS[0], created_at: "2026-12-15T10:00:00Z", matches: hit.length });
      return { id };
    }
    if (/^\/suppressions\/\d+$/.test(path) && method === "DELETE") {
      const i = suppressions.findIndex((x) => x.id === Number(path.slice(14)));
      const [gone] = suppressions.splice(i, 1);
      for (const f of mock.findings) if (f.rule_title === gone.rule_title && f.engine === gone.engine && f.triage_status === "suppressed") f.triage_status = "new";
      return {};
    }
    return answerPlatform(mock.platform, method, path, body) ?? [];
  };

  await page.route("**/api/**", async (route: Route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname.replace(/^\/api/, "");
    const body = req.postDataJSON();
    if (req.method() !== "GET") mock.sent.push({ method: req.method(), path, body });
    const ms = mock.delay(url);
    if (ms) await new Promise((r) => setTimeout(r, ms));
    if (mock.fail(url)) return route.fulfill({ status: 500, json: { error: "base de données indisponible" } }).catch(() => undefined);
    const data = answer(req.method(), path, url.searchParams, body);
    // The page may have left meanwhile.
    return (data === undefined ? route.fulfill({ status: 404, json: { error: "introuvable" } }) : route.fulfill({ json: data })).catch(() => undefined);
  });
  return mock;
}
