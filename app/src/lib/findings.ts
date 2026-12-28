import type { HostReport, Severity } from "./types";

export interface Finding {
  severity: Severity;
  source: string;
  title: string;
  detail: string;
  /** False when a CVE matches the service name but its version is unknown. */
  confirmed: boolean;
}

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function severityFromCvss(score: number | null | undefined): Severity {
  if (score == null || score <= 0) return "info";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

function severityFromName(name: string | undefined, fallback: Severity): Severity {
  if (!name) return fallback;
  return SEVERITIES.find((severity) => severity === name.toLowerCase()) ?? "info";
}

/** Flattens every kind of finding in a host report, most severe first. */
export function collectFindings(host: HostReport): Finding[] {
  const findings: Finding[] = [];
  const add = (severity: Severity, source: string, title: string, detail = "", confirmed = true) =>
    findings.push({ severity, source, title, detail, confirmed });

  for (const f of host.sqli_findings ?? [])
    add("high", "SQL injection", `Parameter “${f.parameter ?? "unknown"}”`, f.url);
  for (const f of host.xss_findings ?? [])
    add("high", "XSS", `Parameter “${f.parameter ?? "unknown"}”`, f.url);
  for (const f of host.js_secrets ?? []) add("high", "Secret in JavaScript", f.type, f.source);
  for (const f of host.cves ?? [])
    add(severityFromCvss(f.cvss_score), "CVE", f.id, f.summary, f.confirmed !== false);
  for (const f of host.cors_findings ?? [])
    add(severityFromName(f.severity, "medium"), "CORS", f.warning ?? "Permissive CORS policy", f.url);
  for (const f of host.http_methods ?? [])
    add(severityFromName(f.severity, "medium"), "HTTP method", f.warning ?? f.method, f.url);
  for (const f of host.open_redirects ?? [])
    add("medium", "Open redirect", `Parameter “${f.parameter ?? "unknown"}”`, f.url);
  for (const f of host.nuclei ?? [])
    add(severityFromName(f.info?.severity, "info"), "Nuclei", f.info?.name ?? "Unnamed template", f["matched-at"]);

  return findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
}
