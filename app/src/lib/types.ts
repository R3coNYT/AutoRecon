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
}

/** Messages sent by the engine, one JSON object per line. `at` is seconds since the scan started. */
export type EngineEvent =
  | { type: "started"; request: ScanRequest; outputDir: string }
  | { type: "step"; at: number; host: string; name: string; state: "running" | "done" | "failed" }
  | { type: "log"; at: number; level: LogLevel; text: string }
  | { type: "host_done"; at: number; host: string; ports: number; cves: number; risk: Risk }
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
}

/** One entry of `subdomains` in report.json. Old or partial reports may miss any field. */
export interface HostReport {
  resolved_ips?: string[] | null;
  nmap_structured?: { open_ports?: Port[] | null; error?: string } | null;
  risk?: Risk | null;
  cms?: string[] | null;
  waf?: string[] | null;
  cves?: { id: string; cvss_score?: number | null; severity?: string; summary?: string; confirmed?: boolean }[] | null;
  nuclei?: { info?: { name?: string; severity?: string }; "matched-at"?: string }[] | null;
  xss_findings?: { url: string; parameter?: string; evidence?: string }[] | null;
  sqli_findings?: { url: string; parameter?: string; evidence?: string }[] | null;
  cors_findings?: { url: string; severity?: string; warning?: string }[] | null;
  js_secrets?: { type: string; source: string }[] | null;
  open_redirects?: { url: string; parameter?: string }[] | null;
  http_methods?: { url: string; method: string; severity?: string; warning?: string }[] | null;
  httpx?: { url: string; title?: string; status_code?: number; webserver?: string }[] | null;
  security_headers?: {
    missing?: { header: string; risk?: string; desc?: string }[];
    present?: string[];
  } | null;
  cookies?: { name: string; missing_flags?: string[]; severity?: string }[] | null;
  tls?: { protocol?: string; not_after?: string; cert_expired?: boolean | null; error?: string } | null;
}

export interface Report {
  client: string;
  target: string;
  generatedAt: string;
  partial?: boolean;
  hosts: Record<string, HostReport>;
  files: { name: string; size: string; kind: "pdf" | "json" | "text" | "image" | "archive" }[];
}
