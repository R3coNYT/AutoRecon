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
  for (const f of host.dom_xss ?? []) add("high", "DOM XSS", f.context ?? "Script run by the page", f.url);
  if (host.takeover?.vulnerable)
    add(
      host.takeover.vulnerable === true ? "high" : "medium",
      "Subdomain takeover",
      host.takeover.warning ?? "Possible takeover",
      host.takeover.cname ?? "",
      host.takeover.vulnerable === true,
    );
  for (const [name, check] of Object.entries(host.service_checks ?? {})) {
    if (check?.warning) add(name === "ssh" ? "medium" : "high", "Exposed service", check.warning, name.toUpperCase());
    else if (check?.note) add("info", "Exposed service", check.note, name.toUpperCase());
  }
  for (const f of host.cloud_buckets ?? [])
    add(severityFromName(f.severity, "info"), "Cloud bucket", f.public ? "Public bucket" : "Private bucket", f.url);
  for (const f of host.jwt_findings ?? [])
    if (f.issues?.length) add(severityFromName(f.severity, "info"), "JWT", f.issues.join(". "), f.source);
  const dns = host.dns_audit;
  if (dns?.zone_transfer?.warning) add("high", "DNS", dns.zone_transfer.warning);
  for (const check of Object.values(dns?.email_security ?? {}))
    if (check?.warning) add("low", "Email security", check.warning);
  if (dns?.wildcard?.warning) add("info", "DNS", dns.wildcard.warning);
  const known = new Set((host.cves ?? []).map((f) => f.id));
  for (const [ip, info] of Object.entries(host.shodan ?? {}))
    for (const id of info?.vulns ?? []) if (!known.has(id)) add("info", "Shodan", id, `Reported for ${ip}`, false);
  for (const f of host.js_secrets ?? []) add("high", "Secret in JavaScript", f.type, f.source);
  for (const f of host.cves ?? [])
    add(severityFromCvss(f.cvss_score ?? f.cvss?.score), "CVE", f.id, f.summary, f.confirmed !== false);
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
