/** Permissions fixed by the server (internal/auth/perms.go). */
export type Perm =
  | "case.read"
  | "case.update"
  | "case.delete"
  | "case.audit"
  | "collections.write"
  | "collectors.write"
  | "evidence.download"
  | "findings.triage"
  | "iocs.write"
  | "case.members"
  | "cases.create"
  | "library.write"
  | "library.tools"
  | "global.write"
  | "deletions.manage"
  | "cases.purge"
  | "cases.admin"
  | "sources.manage"
  | "keys.manage"
  | "settings.manage"
  | "users.manage"
  | "audit.read";

export interface User {
  id: number;
  username: string;
  /** Name of the role; role_label is what people read. */
  role: string;
  role_label: string;
  disabled: boolean;
  created_at: string;
  last_login_at: string | null;
  display_name: string;
  email: string;
  /** Signs in with a password; sso: through the identity provider. Both may be true. */
  has_password: boolean;
  sso: boolean;
  /** The groups of the identity provider set the role at each sign-in. */
  role_from_groups: boolean;
  /** Only for the signed-in user. */
  permissions?: Perm[];
}

/** Permissions given by the role in a case, not by the role on the platform. */
export const CASE_PERMS: ReadonlySet<Perm> = new Set<Perm>([
  "case.read",
  "case.update",
  "case.delete",
  "case.audit",
  "case.members",
  "collections.write",
  "collectors.write",
  "evidence.download",
  "findings.triage",
  "iocs.write",
]);

export interface Member {
  user_id: number;
  username: string;
  disabled: boolean;
  role: string;
  role_label: string;
  added_by: string;
  added_at: string;
}

export interface PermissionDef {
  id: Perm;
  scope: "platform" | "case";
  label: string;
  text: string;
}

export interface RoleDef {
  name: string;
  label: string;
  description: string;
  builtin: boolean;
  all_permissions: boolean;
  permissions: Perm[];
  users: number;
  /** Members of a case with this role. */
  memberships: number;
  updated_at: string;
}

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "informational"];

export interface Case {
  id: number;
  name: string;
  description: string;
  status: "open" | "closed";
  /** "legacy": evidence not moved yet to the case's own database. */
  state: "legacy" | "creating" | "ready";
  state_error: string;
  created_by: string;
  created_at: string;
  collections: number;
  collectors: number;
  critical: number;
  high: number;
  /** Rules with an open finding of that severity, and rules with a finding nobody has looked at. */
  critical_rules: number;
  high_rules: number;
  to_triage: number;
  machines: number;
  last_activity: string | null;
  /** User names of the members. */
  members: string[];
  /** The signed-in user in this case. Only a holder of cases.admin sees cases where member is false. */
  member: boolean;
  permissions: Perm[];
}

export interface ArtifactParam {
  name: string;
  default: string;
  description: string;
  type: string;
  choices?: string[];
}

export interface Artifact {
  name: string;
  description: string;
  os: "windows" | "linux" | "darwin" | "any";
  built_in: boolean;
  params: ArtifactParam[] | null;
}

export interface Catalog {
  velociraptor_version: string;
  definitions: Record<string, string>;
  updated_at: string;
  artifacts: Artifact[];
}

export interface Target {
  OS: string;
  Arch: string;
  Label: string;
}

export interface VeloOptions {
  os: string;
  arch: string;
  artifacts: { name: string; params?: Record<string, string> }[];
  format: string;
  compression_level: number;
  concurrency: number;
  cpu_limit: number;
  progress_timeout: number;
  timeout: number;
  password?: string;
  encryption_key_id?: number;
  filename_template: string;
  output_directory: string;
}

export interface OrcOptions {
  archives: string[];
  exclude_commands: string[];
  yara_mode: "default" | "library";
  yara_rule_ids: number[];
}

export interface UacOptions {
  profile: string;
  start_date?: string;
  end_date?: string;
  hash_collected?: boolean;
  password?: string;
  memory_dump?: boolean;
}

export interface Collector {
  id: number;
  case_id: number;
  case_name: string;
  name: string;
  tool: "velociraptor" | "orc" | "uac";
  os: string;
  arch: string;
  options: { velociraptor?: VeloOptions; orc?: OrcOptions; uac?: UacOptions };
  status: "queued" | "building" | "ready" | "failed";
  error: string;
  log?: string;
  file_name: string;
  file_size: number;
  sha256: string;
  tool_versions: Record<string, string>;
  outdated: boolean;
  created_by: string;
  created_at: string;
  built_at: string | null;
}

export interface OrcCommand {
  keyword: string;
  run: string;
  optional: boolean;
  systemtype?: string;
  winver?: string;
  tools?: string[];
  configs?: string[];
  internal: boolean;
}

export interface OrcArchive {
  keyword: string;
  name: string;
  optional: boolean;
  commands: OrcCommand[];
}

export interface OrcProfile {
  profile: { archives: OrcArchive[] };
  versions: Record<string, string>;
  available_tools: string[] | null;
  missing_tools: string[] | null;
  default_yara: string;
}

export interface Run {
  id: number;
  engine: string;
  status: "queued" | "running" | "done" | "failed" | "skipped";
  source_versions: Record<string, string>;
  stats: Record<string, any>;
  error: string;
  log?: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Collection {
  id: number;
  case_id: number;
  case_name: string;
  name: string;
  original_filename: string;
  format: string;
  hostname: string;
  os: string;
  status: "uploading" | "uploaded" | "extracting" | "moving" | "ready" | "failed";
  error: string;
  size: number;
  sha256: string;
  meta?: Record<string, any>;
  uploaded_by: string;
  created_at: string;
  findings: Partial<Record<Severity, number>>;
  events: number;
  runs?: Run[];
  outdated?: Record<string, boolean>;
  active_runs: number;
}

export type TriageStatus = "new" | "in_progress" | "true_positive" | "false_positive" | "benign" | "suppressed";
export const OPEN_STATUSES: TriageStatus[] = ["new", "in_progress", "true_positive"];
export const CLOSED_STATUSES: TriageStatus[] = ["false_positive", "benign", "suppressed"];

export interface Finding {
  id: number;
  collection_id: number;
  collection_name: string;
  collection_host: string;
  engine: string;
  ts: string | null;
  severity: Severity;
  rule_title: string;
  rule_id: string;
  host: string;
  target: string;
  data: any;
  fingerprint: string;
  triage_status: TriageStatus;
  triage_note: string;
  assignee_id: number | null;
  assignee: string;
  triage_updated_at: string | null;
  triage_updated_by: string;
}

export interface RuleSummary {
  rule: string;
  engine: string;
  severity: Severity;
  count: number;
  open: number;
  hosts: number;
  first: string | null;
  last: string | null;
}

export interface Suppression {
  id: number;
  case_id: number | null;
  case_name: string;
  engine: string;
  rule_title: string;
  host: string;
  target_contains: string;
  reason: string;
  created_by: string;
  created_at: string;
  matches: number;
}

export type IocType = "ip" | "domain" | "hostname" | "url" | "hash" | "filename" | "path" | "registry" | "user" | "string";
export const IOC_TYPES: IocType[] = ["ip", "domain", "hostname", "url", "hash", "filename", "path", "registry", "user", "string"];

export interface Ioc {
  id: number;
  case_id: number | null;
  case_name: string;
  type: IocType;
  value: string;
  description: string;
  severity: Severity;
  source: string;
  enabled: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
  matches: number;
  hosts: number;
  last_seen: string | null;
}

export interface CaseEvent {
  id: number;
  collection_id: number;
  collection_name: string;
  hostname: string;
  ts: string | null;
  artifact: string;
  message: string;
  data?: any;
}

export interface PivotHost {
  collection_id: number;
  collection_name: string;
  hostname: string;
  events: number;
  events_first: string | null;
  events_last: string | null;
  findings: number;
  findings_first: string | null;
  findings_last: string | null;
}

export interface TimelineEvent {
  id: number;
  ts: string | null;
  artifact: string;
  message: string;
  data?: any;
}

export interface SourceSpec {
  type: "github-release" | "github-repo" | "http";
  repo?: string;
  ref?: string;
  assets?: string[];
  urls?: string[];
  subpaths?: string[];
  entry?: string;
}

export interface Source {
  id: string;
  name: string;
  description: string;
  category: "tool" | "detection" | "collection";
  role: string;
  spec: SourceSpec;
  builtin: boolean;
  enabled: boolean;
  auto_update: boolean;
  pinned_version: string;
  current_version: string;
  latest_version: string;
  last_checked_at: string | null;
  last_updated_at: string | null;
  last_error: string;
  update_available: boolean;
  updating: boolean;
}

export interface SourceVersion {
  version: string;
  size: number;
  installed_at: string;
  current: boolean;
}

export interface Settings {
  auto_update: boolean;
  update_interval_hours: number;
  auto_reanalyze: boolean;
  last_auto_update: string | null;
}

export interface YaraRule {
  id: number;
  name: string;
  description: string;
  content: string;
  enabled: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface SigmaRuleInfo {
  title: string;
  id?: string;
  level?: string;
  logsource: string;
  correlation?: boolean;
  /** Engine evaluating the rule: weblogs, linuxlogs, chainsaw; "" when none. */
  engine: string;
  note?: string;
}

export interface SigmaRule {
  id: number;
  name: string;
  description: string;
  content: string;
  enabled: boolean;
  rules: SigmaRuleInfo[];
  error?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface SigmaImportResult {
  created: number;
  updated: number;
  items: { file: string; name?: string; status: "created" | "updated" | "unchanged" | "error"; error?: string; rules?: number }[];
}

export interface Job {
  id: number;
  kind: string;
  payload: any;
  status: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface CollectorProfile {
  id: number;
  name: string;
  description: string;
  tool: "velociraptor" | "orc";
  options: { velociraptor?: VeloOptions; orc?: OrcOptions };
  created_by: string;
  updated_at: string;
}

export interface SealingKey {
  id: number;
  name: string;
  certificate: string;
  fingerprint: string;
  subject: string;
  not_after: string | null;
  has_private_key: boolean;
  created_by: string;
  created_at: string;
  in_use: number;
}

export interface CustomArtifact {
  id: number;
  name: string;
  definition: string;
  enabled: boolean;
  created_by: string;
  updated_at: string;
}

/** Verified deletion of a case, a collection or a collector (ADR 0021). */
export interface Deletion {
  id: number;
  kind: "case" | "collection" | "collector";
  target_id: number;
  status: "queued" | "running" | "done" | "failed";
  step: string;
  error: string;
  requested_by: string;
  requested_at: string;
  finished_at: string | null;
  /** The certificate: numbers and hashes, never a name. */
  report?: { collections?: { id: number; sha256?: string; size?: number; events?: number }[]; findings?: number; iocs?: number; checks?: string[] };
}

/** A group of the identity provider mapped to a role (Users page, Entra ID). */
export interface GroupRole {
  id: number;
  value: string;
  label: string;
  role: string;
  role_label: string;
  position: number;
  /** Accounts seen in this group at their last sign-in. */
  accounts: number;
}

export interface GroupRoles {
  claim: string;
  mappings: GroupRole[];
  /** Groups seen at sign-in and not mapped. */
  seen: { value: string; accounts: number }[];
}

/** What the sign-in page offers. local: who signs in with a password. */
export interface AuthConfig {
  oidc: { label: string; login: string } | null;
  local: "on" | "admin" | "off";
}

/** An API token (ADR 0025); its value is shown once, at creation. */
export interface ApiToken {
  id: number;
  user_id: number;
  username: string;
  name: string;
  /** First characters of the value, to recognise it. */
  prefix: string;
  /** Role limiting the token; null: the permissions of the account. */
  role: string | null;
  role_label: string | null;
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
  expired: boolean;
}

/** Collection report (ADR 0029): what the collector ran and what came of it. */
export type ReportStatus = "collected" | "partial" | "not_found" | "failed" | "interrupted" | "skipped" | "unknown";

export interface ReportItem {
  name: string;
  tool?: string;
  status: ReportStatus;
  detail?: string;
  exit_code?: string;
  seconds?: number;
  files?: number;
  rows?: number;
  messages?: string[];
  children?: ReportItem[];
}

export interface CollectionReport {
  format: string;
  tool?: string;
  start?: string;
  end?: string;
  totals: { label: string; counts: Partial<Record<ReportStatus, number>> }[];
  groups: { name: string; status: ReportStatus; start?: string; end?: string; items: ReportItem[] }[];
  notes: string[];
  sources: string[];
}
