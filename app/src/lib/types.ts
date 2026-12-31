export type NmapMode = "auto" | "full" | "top200" | "custom";
export type RiskLevel = "HIGH" | "MEDIUM" | "LOW" | "POTENTIAL";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type LogLevel = "info" | "warning" | "error";

export interface ScanRequest {
  client: string;
  target: string;
  nmapMode: NmapMode;
  nmapArgs: string;
  options: Record<string, boolean>;
  /** Finish the interrupted scan of this target. The engine takes the options from its report */
  resume?: boolean;
}

/** Kinds of tests that a scan can leave out. Same names as RULES in core/scope.py. */
export type Rule = "dos" | "load" | "fuzz" | "forms";

/** A password to sign in with, or a session that is already open: its cookies, or its token */
export type AccountKind = "password" | "cookie" | "token";

export interface Credential {
  /** Page where the account signs in, or that its session opens */
  url: string;
  login: string;
  kind: AccountKind;
  /** Never comes back from the engine. Absent: the saved one stays */
  password?: string | null;
}

/** What was agreed for a target */
export interface Scope {
  /** Pages, names, *.names, addresses and ranges. With a list, nothing else is scanned */
  targets: string[];
  credentials: Credential[];
  technologies: string[];
  outOfScope: string[];
  rules: Rule[];
  /** In the words of the client */
  forbidden: string[];
}

export interface SavedScope {
  /** Name of the folder of the client */
  client: string;
  target: string;
  scope: Scope;
}

/** The scope inside a report, with what came of it */
export interface ReportScope {
  targets?: string[];
  credentials?: { url: string; login: string; kind?: AccountKind; state: "ok" | "failed" | "unused"; reason?: string | null }[];
  technologies?: string[];
  outOfScope?: string[];
  rules?: string[];
  forbidden?: string[];
  skipped?: { host: string; reason: string }[];
}

/** Events of the engine, plus those the shell adds (see scan.rs). `at` is seconds since the scan started. */
export type EngineEvent =
  | { type: "requested"; request: ScanRequest }
  | { type: "clock"; at: number }
  | { type: "stopping" }
  | { type: "lost"; detail: string }
  /** `ai`: an AI runs this scan, without the standard steps */
  | { type: "started"; request: ScanRequest; outputDir: string; ai?: boolean }
  | { type: "step"; at: number; host: string; name: string; state: "running" | "done" | "failed" | "skipped"; reason?: string }
  | { type: "log"; at: number; level: LogLevel; text: string }
  | { type: "host_done"; at: number; host: string; ports: number; cves: number; risk: Risk | null }
  | { type: "host_failed"; at: number; host: string; reason: string }
  | {
      type: "finished";
      at: number;
      state: "completed" | "cancelled" | "failed" | "no_hosts";
      reason?: string;
    };

export interface Risk {
  score: number;
  level: RiskLevel;
  reasons?: string[];
}

export interface Port {
  port: number;
  proto: string;
  service: string;
  product?: string | null;
  version?: string | null;
  scripts?: { name: string; output: string }[] | null;
}

/** A page or a file of a website, as the crawler saw it */
export interface WebPage {
  url: string;
  status?: number | null;
  title?: string | null;
  type?: string | null;
  redirects_to?: string | null;
  /** start, link, scope, sitemap or robots.txt */
  found?: string;
  /** Account that opened it */
  login?: string;
}

/** One entry of `subdomains` in report.json. Old or partial reports may miss any field. */
export interface HostReport {
  resolved_ips?: string[] | null;
  nmap_structured?: { open_ports?: Port[] | null; error?: string } | null;
  risk?: Risk | null;
  cms?: string[] | null;
  waf?: string[] | null;
  cves?:
    | {
        id: string;
        cvss_score?: number | null;
        /** Older reports */
        cvss?: { score?: number | null } | null;
        summary?: string;
        confirmed?: boolean;
      }[]
    | null;
  nuclei?: { info?: { name?: string; severity?: string }; "matched-at"?: string; "matcher-name"?: string }[] | null;
  xss_findings?: { url: string; parameter?: string; evidence?: string }[] | null;
  sqli_findings?: { url: string; parameter?: string; evidence?: string }[] | null;
  cors_findings?: { url: string; severity?: string; warning?: string }[] | null;
  js_secrets?: { type: string; source: string; match?: string }[] | null;
  open_redirects?: { url: string; parameter?: string }[] | null;
  http_methods?: { url: string; method: string; severity?: string; warning?: string }[] | null;
  httpx?: { url: string; title?: string; status_code?: number; webserver?: string }[] | null;
  security_headers?: {
    missing?: { header: string; risk?: string; desc?: string }[];
    present?: string[];
  } | null;
  cookies?: { name: string; missing_flags?: string[]; severity?: string }[] | null;
  dom_xss?: { url: string; context?: string }[] | null;
  jwt_findings?: { source?: string; issues?: string[]; severity?: string }[] | null;
  takeover?: { vulnerable?: boolean | "potential"; warning?: string; cname?: string | null } | null;
  service_checks?: Record<string, { warning?: string | null; note?: string } | null> | null;
  cloud_buckets?:
    | {
        url: string;
        public?: boolean;
        bucket_name?: string;
        source?: string;
        /** From here, since the engine 1.2 */
        own?: boolean;
        missing?: boolean;
        found_in?: string | null;
      }[]
    | null;
  dns_audit?: {
    zone_transfer?: { warning?: string | null } | null;
    email_security?: Record<string, { warning?: string | null } | null> | null;
    wildcard?: { warning?: string | null } | null;
  } | null;
  shodan?: Record<string, { vulns?: string[] | null }> | null;
  tls?: {
    protocol?: string;
    not_after?: string;
    cert_expired?: boolean | null;
    trusted?: boolean | null;
    trust_error?: string | null;
    error?: string | null;
  } | null;
  /** From here, missing in the list of reports and in reports made before the engine 1.1 */
  pages?: WebPage[] | null;
  web_files?: WebPage[] | null;
  not_visited?: string[] | null;
  dir_bruteforce?: { url?: string; status?: number | null; redirect?: string | null }[] | null;
  robots_sitemap?: { sitemap_urls?: string[] | null; disallowed_urls?: string[] | null } | null;
  param_discovery?: { url: string; method?: string; parameters?: string[] | null }[] | null;
  login_forms?: { page?: string; action?: string; method?: string }[] | null;
  /** The path is inside the folder of the scan */
  screenshots?: { url: string; title?: string | null; screenshot_path?: string | null }[] | null;
  checks?: { name: string; state: string; reason?: string | null }[] | null;
  theharvester?: { emails?: string[] | null; subdomains?: string[] | null } | null;
  /** Ports by address */
  masscan?: Record<string, number[]> | null;
  http?: { final_url?: string; status?: number }[] | null;
}

export interface Report {
  /** Folder of the scan inside results/ */
  id: string;
  /** Null for a scan made by the CLI without a client folder */
  client: string | null;
  target: string;
  /** ISO date, or milliseconds when only the folder date is known */
  generatedAt: string | number | null;
  partial?: boolean;
  /** Hosts that an interrupted scan still has to analyse. Null when it cannot be finished */
  remaining?: number | null;
  /** Driven by an AI: its report is a file, there are no hosts */
  ai?: boolean;
  /** Why report.json could not be read */
  error?: string | null;
  hosts: Record<string, HostReport>;
  /** Only in an open report */
  scope?: ReportScope | null;
  files: { name: string; size: number }[];
}

/** What someone thinks of a finding. Empty: still to review */
export type Decision = "" | "confirmed" | "false_positive" | "accepted";

export interface Finding {
  /** Names the same problem in every scan of the target */
  key: string;
  host: string;
  severity: Severity;
  category: string;
  title: string;
  where: string;
  evidence: string;
  links: string[];
  /** False when someone has to check it, such as a CVE for software whose version is unknown */
  confirmed: boolean;
  /** What the check itself advises */
  fix: string;
  state: Decision;
  note: string;
  /** It was set aside, then became more serious */
  reopened: Decision;
  cves?: {
    id: string;
    score: number | null;
    severity: Severity;
    summary: string;
    exploited: boolean;
    /** Probability from 0 to 1 that it is used in attacks within 30 days. Null when unknown */
    epss: number | null;
    fix: boolean;
  }[];
}

export interface Advice {
  meaning: string;
  steps: string[];
  check: string;
  example: { for: string; code: string } | null;
}

/** One of the previous scans of a target, kept as an archive */
export interface PreviousScan {
  id: string;
  date: string;
  ai: boolean;
  partial: boolean;
  hosts: number;
  error: string | null;
}

export interface Changes {
  /** The scan it is compared with */
  against: string;
  date: string;
  known: number;
  /** Key of a finding: why the other scan could not see it, or null */
  new: Record<string, string | null>;
  gone: Finding[];
  /** This scan cannot tell whether they are fixed */
  unchecked: (Finding & { reason: string })[];
}

/** What the engine says about the findings of a scan (see examine in core/review.py) */
export interface Examination {
  findings: Finding[];
  /** The decisions could not be read */
  problem: string | null;
  /** By category, in the language of the reports */
  advice: Record<string, Advice>;
  labels: { lang: string; fix: string; example: string; check: string };
  scans: PreviousScan[];
  /** Those that this scan can be compared with */
  comparable: string[];
  changes: Changes | null;
}

export type FindingCounts = Record<string, Partial<Record<Severity, number>>>;

export interface Listing {
  clients: string[];
  reports: Report[];
}

export interface EngineStatus {
  state: "current" | "outdated" | "newer" | "incomplete" | "missing";
  version: string | null;
  required: string;
  path: string;
  canScan: boolean;
  /** Whether this account may write in the folder of the engine */
  writable: boolean;
  /** Whether restarting as administrator would give more rights */
  canElevate: boolean;
}

export type SetupStep = "engine" | "python" | "packages" | "files";

export type SetupEvent =
  | { type: "step"; name: SetupStep }
  | { type: "progress"; percent: number }
  | { type: "log"; text: string };

export interface SetupFailure {
  message: string;
  needsAdmin: boolean;
}

/** What runs besides scans */
export type JobRequest =
  | { action: "plugin"; id: string; values: Record<string, string> }
  | { action: "map"; client: string; target: string; replace: boolean }
  | { action: "install"; tool: string };

export type JobEvent =
  | { type: "requested"; request: JobRequest }
  | { type: "started" }
  | { type: "clock"; at: number }
  | { type: "stopping" }
  | { type: "lost"; detail: string }
  | { type: "log"; text: string }
  | { type: "finished"; state: "completed" | "cancelled" | "failed"; reason?: string };

export type ImageKind = "logo" | "sign";

export type AiProvider = "openai" | "claude";

export interface AiModel {
  id: string;
  name: string;
}

export type SecretKey = "shodanKey" | "openaiKey" | "claudeKey";

/** Shared with the CLI. API keys never come back from the engine, only whether there is one. */
export interface Settings {
  nmapMode: NmapMode;
  nmapArgs: string;
  shodanKey: boolean;
  ai: boolean;
  /** The only AI that scans use. Both can have a key. */
  aiProvider: AiProvider;
  openaiKey: boolean;
  claudeKey: boolean;
  openaiModel: string;
  claudeModel: string;
  language: string;
  /** On the cover of the PDF reports */
  name: string;
  /** A small copy as a data URL. False without an image, true when it cannot be shown. */
  images: Record<ImageKind, string | boolean>;
}

/** An empty key removes the saved one. */
export type SettingsChanges = Partial<
  Omit<Settings, "images" | SecretKey> & Record<SecretKey, string>
>;

export interface Tool {
  name: string;
  usedFor: string;
  required: boolean;
  aiOnly: boolean;
  installed: boolean;
  version: string | null;
  /** Where the app would install it from. Null when it cannot, `manual` then says what to do. */
  source: string | null;
  manual: string | null;
}

export interface Plugin {
  id: string;
  name: string;
  description: string;
  /** Null when the plugin only runs in the CLI */
  form: { action: string; fields: { name: string; label: string; type: "target" | "text"; placeholder: string }[] } | null;
  screen: "mapping" | null;
  error: string | null;
}

export interface NetworkMap {
  /** client/folder */
  id: string;
  client: string;
  target: string;
  hosts: number | null;
  generatedAt: number;
  /** Folders of the client that have a PDF report, the one of the same target first */
  reports: string[];
  /** Those that already include this map */
  attached: string[];
}
