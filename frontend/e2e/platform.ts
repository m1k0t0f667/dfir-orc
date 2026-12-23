import type { ApiToken, Collector, CollectorProfile, CustomArtifact, GroupRoles, Ioc, Job, PermissionDef, RoleDef, SealingKey, SigmaRule, Source, User, YaraRule } from "../src/types";

// What the platform holds outside of any case: collectors, their library,
// sources, rules, accounts. Made-up data only.

const at = (minutesAgo: number) => new Date(Date.now() - minutesAgo * 60000).toISOString();

export function seedPlatform() {
  const collectors = [
    { id: 1, case_id: 1, case_name: "INC-2026-058 — Rançongiciel, Ateliers Morvan", name: "Postes Windows, triage rapide", tool: "velociraptor", os: "windows", arch: "amd64", status: "ready", outdated: true, file_name: "collecteur-postes.exe", file_size: 6.2e7 },
    { id: 2, case_id: 1, case_name: "INC-2026-058 — Rançongiciel, Ateliers Morvan", name: "Serveurs, collecte complète", tool: "orc", os: "windows", arch: "amd64", status: "building", outdated: false, file_name: "", file_size: 0 },
    { id: 3, case_id: 2, case_name: "INC-2026-061 — Messagerie compromise, cabinet Roussel", name: "Passerelle Linux", tool: "uac", os: "linux", arch: "amd64", status: "failed", outdated: false, file_name: "", file_size: 0, error: "profil introuvable" },
  ].map((c) => ({ error: "", sha256: "9f2c".repeat(16), tool_versions: { velociraptor: "0.75.2" }, options: {}, created_by: "c.martel", created_at: at(3000), built_at: c.status === "ready" ? at(2990) : null, ...c })) as Collector[];

  const profiles = [
    { id: 1, name: "Triage Windows", description: "Journaux, exécutions, persistance", tool: "velociraptor", options: { velociraptor: { artifacts: [{ name: "Windows.KapeFiles.Targets" }, { name: "Windows.System.Pslist" }], password: "" } } },
    { id: 2, name: "Serveur complet", description: "", tool: "orc", options: { orc: { archives: ["General", "Little", "Detail"] } } },
  ].map((p) => ({ created_by: "l.nguyen", updated_at: at(9000), ...p })) as unknown as CollectorProfile[];

  const keys: SealingKey[] = [
    { id: 1, name: "Cellule de réponse 2026", certificate: "", fingerprint: "3A:91:5C:0E:77:B2:4D:18", subject: "CN=cellule-reponse.example", not_after: "2027-12-31T00:00:00Z", has_private_key: true, created_by: "c.martel", created_at: at(40000), in_use: 2 },
    { id: 2, name: "Prestataire externe", certificate: "", fingerprint: "C4:02:9E:6B:51:AA:F0:33", subject: "CN=prestataire.example", not_after: "2026-12-31T00:00:00Z", has_private_key: false, created_by: "c.martel", created_at: at(20000), in_use: 0 },
  ];

  const artifacts: CustomArtifact[] = [
    { id: 1, name: "Custom.Windows.Compta.Journaux", definition: "name: Custom.Windows.Compta.Journaux\nsources:\n  - query: SELECT * FROM glob(globs='C:/Compta/**/*.log')\n", enabled: true, created_by: "s.okafor", updated_at: at(7000) },
  ];

  const sources = [
    { id: "sigma", name: "SigmaHQ", category: "detection", role: "sigma", spec: { type: "github-repo", repo: "SigmaHQ/sigma", ref: "master", subpaths: ["rules"] }, current_version: "a41c9e07d2b8", latest_version: "f07b3355aa10", update_available: true },
    { id: "hayabusa-rules", name: "Règles Hayabusa", category: "detection", role: "hayabusa-rules", spec: { type: "github-repo", repo: "Yamato-Security/hayabusa-rules" }, current_version: "77d0c1e4b9aa", latest_version: "77d0c1e4b9aa", last_error: "dépôt injoignable\ndial tcp: i/o timeout" },
    { id: "yara-interne", name: "Règles YARA internes", builtin: false, category: "detection", role: "yara", spec: { type: "http", urls: ["https://depot.example/yara/regles.zip"] }, current_version: "2026-12-01", latest_version: "2026-12-01", pinned_version: "2026-12-01" },
    { id: "velociraptor", name: "Velociraptor", category: "collection", role: "velociraptor", spec: { type: "github-release", repo: "Velocidex/velociraptor" }, current_version: "v0.75.2", latest_version: "v0.75.2" },
    { id: "uac", name: "UAC", category: "collection", role: "uac", spec: { type: "github-release", repo: "tclahr/uac" }, current_version: "", latest_version: "v3.2.0", enabled: false },
    { id: "hayabusa", name: "Hayabusa", category: "tool", role: "hayabusa", spec: { type: "github-release", repo: "Yamato-Security/hayabusa" }, current_version: "v3.6.0", latest_version: "v3.6.0", updating: true },
  ].map((s) => ({ description: "", builtin: true, enabled: true, auto_update: true, pinned_version: "", last_checked_at: at(50), last_updated_at: at(4300), last_error: "", update_available: false, updating: false, ...s })) as Source[];

  const yara: YaraRule[] = [
    { id: 1, name: "webshell_aspx_morvan", description: "Web shell vu sur SRV-IIS01", content: 'rule webshell_aspx_morvan {\n  strings:\n    $a = "eval(Request.Item"\n  condition:\n    $a\n}\n', enabled: true, created_by: "c.martel", created_at: at(6000), updated_at: at(5000) },
    { id: 2, name: "rclone_config", description: "", content: 'rule rclone_config { strings: $a = "[remote]" condition: $a }\n', enabled: false, created_by: "l.nguyen", created_at: at(9000), updated_at: at(9000) },
  ];

  const sigma = [
    { id: 1, name: "Connexion RDP depuis une adresse publique", description: "Suite à INC-2026-058", rules: [{ title: "External Remote RDP Logon", level: "high", logsource: "windows/security", engine: "chainsaw" }] },
    { id: 2, name: "Lot proxy", description: "", rules: [{ title: "Suspicious User-Agent", level: "medium", logsource: "proxy", engine: "weblogs" }, { title: "Téléchargement d'exécutable", level: "low", logsource: "proxy", engine: "weblogs" }] },
    { id: 3, name: "Brouillon", description: "", enabled: false, rules: [], error: "ligne 4 : champ « detection » manquant" },
  ].map((r) => ({ content: "title: règle\n", enabled: true, created_by: "s.okafor", created_at: at(8000), updated_at: at(3000), ...r })) as SigmaRule[];

  const iocs = [
    { id: 1, type: "ip", value: "203.0.113.47", description: "Serveur de commande", severity: "critical", matches: 41, hosts: 3, last_seen: at(900) },
    { id: 2, type: "domain", value: "maj-compta.example", description: "", severity: "high", matches: 0, hosts: 0, last_seen: null },
    { id: 3, type: "hash", value: "d41d8cd98f00b204e9800998ecf8427e", description: "rclone renommé", severity: "medium", enabled: false, matches: 0, hosts: 0, last_seen: null },
  ].map((i) => ({ case_id: null, case_name: "", source: "", enabled: true, created_by: "c.martel", created_at: at(5000), updated_at: at(5000), ...i })) as Ioc[];

  const jobs: Job[] = [
    { id: 41, kind: "analysis.run", payload: { collection_id: 13, run_id: 7 }, status: "running", error: "", created_at: at(3), started_at: at(2), finished_at: null },
    { id: 40, kind: "sources.update", payload: { source_id: "hayabusa-rules" }, status: "failed", error: "dépôt injoignable\ndial tcp: i/o timeout", created_at: at(9), started_at: at(9), finished_at: at(8) },
    { id: 39, kind: "collection.ingest", payload: { collection_id: 12 }, status: "done", error: "", created_at: at(60), started_at: at(60), finished_at: at(52) },
    { id: 38, kind: "collector.build", payload: { collector_id: 1 }, status: "done", error: "", created_at: at(3000), started_at: at(3000), finished_at: at(2990) },
  ];

  const users = [
    { id: 1, username: "c.martel", role: "admin", role_label: "Administrateur", display_name: "Camille Martel", last_login_at: at(30) },
    { id: 2, username: "l.nguyen", role: "analyst", role_label: "Analyste", display_name: "Linh Nguyen", last_login_at: at(400), sso: true, has_password: false, role_from_groups: true, email: "l.nguyen@cellule-reponse.example" },
    { id: 3, username: "s.okafor", role: "lead", role_label: "Responsable de dossier", display_name: "", last_login_at: at(5000) },
    { id: 4, username: "stagiaire", role: "viewer", role_label: "Lecteur", display_name: "", last_login_at: null, disabled: true },
  ].map((u) => ({ disabled: false, created_at: at(90000), email: "", has_password: true, sso: false, role_from_groups: false, ...u })) as User[];

  const roles = [
    { name: "viewer", label: "Lecteur", users: 1, permissions: ["case.read"] },
    { name: "analyst", label: "Analyste", users: 1, permissions: ["case.read", "findings.triage", "iocs.write"] },
    { name: "lead", label: "Responsable de dossier", users: 1, permissions: ["case.read", "case.update", "members.manage"] },
    { name: "admin", label: "Administrateur", users: 1, all_permissions: true, permissions: [] },
    { name: "auditeur", label: "Auditeur externe", builtin: false, users: 0, memberships: 0, description: "Lecture et journal, sans téléchargement", permissions: ["case.read"] },
  ].map((r) => ({ description: "", builtin: true, all_permissions: false, memberships: 2, updated_at: at(90000), ...r })) as RoleDef[];

  const permissions = [
    { id: "case.read", scope: "case", label: "Lire le dossier", text: "collectes, détections, timeline" },
    { id: "findings.triage", scope: "case", label: "Trier les détections", text: "statut, analyste, commentaire" },
    { id: "users.manage", scope: "platform", label: "Gérer les comptes", text: "créer, désactiver, changer de rôle" },
  ] as PermissionDef[];

  const groups: GroupRoles = { claim: "groups", mappings: [], seen: [] };
  const allTokens: ApiToken[] = [
    { id: 7, user_id: 2, username: "l.nguyen", name: "agent-lecture", prefix: "dfl_9f2c", role: "viewer", role_label: "Lecteur", created_at: at(4000), expires_at: at(-80000), last_used_at: at(12), expired: false },
  ];
  return { collectors, profiles, keys, artifacts, sources, yara, sigma, iocs, jobs, users, roles, permissions, groups, allTokens };
}

export type Platform = ReturnType<typeof seedPlatform>;

/** The answer to a platform route, or undefined when the route is not one. */
export function answerPlatform(p: Platform, method: string, path: string, body: any): unknown {
  const lists: Record<string, { id: number | string; name?: string }[]> = {
    "/collectors": p.collectors,
    "/collector-profiles": p.profiles,
    "/encryption-keys": p.keys,
    "/custom-artifacts": p.artifacts,
    "/yara-rules": p.yara,
    "/sigma-rules": p.sigma,
    "/iocs": p.iocs,
    "/users": p.users,
    "/sources": p.sources,
  };
  const one = path.match(/^(\/[a-z-]+)\/([\w-]+)$/);
  if (one && lists[one[1]]) {
    const list = lists[one[1]];
    const i = list.findIndex((x) => String(x.id) === one[2]);
    if (i < 0) return undefined;
    if (method === "DELETE") list.splice(i, 1);
    else if (method === "PATCH" || method === "PUT") Object.assign(list[i], body);
    return method === "GET" ? list[i] : {};
  }
  if (path.startsWith("/roles/") && method === "DELETE") {
    p.roles.splice(p.roles.findIndex((r) => r.name === path.slice(7)), 1);
    return {};
  }
  if (method !== "GET") return undefined;
  if (path === "/sources") return { sources: p.sources, roles: { yara: "Règles YARA", sigma: "Règles Sigma" } };
  if (lists[path]) return lists[path];
  if (path === "/settings") return { auto_update: true, update_interval_hours: 24, auto_reanalyze: false, last_auto_update: at(300) };
  if (path === "/yara-ruleset") return { ruleset: { version: "b7e1", files: 412, skipped: { "packer_generic.yar": "identifiant dupliqué" }, inputs: { yara: "1" } }, inputs: { yara: "1" } };
  if (path === "/jobs") return p.jobs;
  if (path === "/roles") return p.roles;
  if (path === "/permissions") return p.permissions;
  if (path === "/sso/groups") return p.groups;
  if (path === "/tokens/all") return p.allTokens;
  return undefined;
}
