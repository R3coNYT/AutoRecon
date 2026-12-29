import { plural } from "./format";
import type { HostReport, Severity } from "./types";

export interface Finding {
  severity: Severity;
  source: string;
  title: string;
  detail: string;
  /** False when someone has to check it, such as a CVE for software whose version is unknown. */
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

const SENSITIVE_PORTS: Record<number, string> = {
  21: "FTP", 23: "Telnet", 445: "Windows file sharing", 1433: "SQL Server", 3306: "MySQL", 3389: "Remote Desktop",
  5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 27017: "MongoDB",
};
const SERVICE_SEVERITY: Record<string, Severity> = { redis: "critical", mongodb: "critical", ssh: "medium" };

function certificateProblem(tls: HostReport["tls"]): string | null {
  if (tls?.cert_expired) return "The certificate has expired";
  if (tls?.trusted === false) return `The certificate is not trusted: ${tls.trust_error ?? "unknown reason"}`;
  return tls?.error?.includes("CERTIFICATE_VERIFY_FAILED") ? "The certificate is not trusted" : null;
}

/** Flattens every kind of finding in a host report, most severe first. Same rules as core/findings.py. */
export function collectFindings(host: HostReport): Finding[] {
  const findings: Finding[] = [];
  const add = (severity: Severity, source: string, title: string, detail = "", confirmed = true) =>
    findings.push({ severity, source, title, detail, confirmed });

  for (const f of host.sqli_findings ?? [])
    add("critical", "SQL injection", `Parameter “${f.parameter ?? "unknown"}”`, f.url);
  for (const f of host.xss_findings ?? [])
    add("high", "XSS", `Parameter “${f.parameter ?? "unknown"}”`, f.url, false);
  for (const f of host.dom_xss ?? []) add("high", "DOM XSS", f.context ?? "Script run by the page", f.url);
  if (host.takeover?.vulnerable)
    add(
      host.takeover.vulnerable === true ? "high" : "low",
      "Subdomain takeover",
      host.takeover.warning ?? "Possible takeover",
      host.takeover.cname ?? "",
      host.takeover.vulnerable === true,
    );
  for (const [name, check] of Object.entries(host.service_checks ?? {})) {
    if (check?.warning) add(SERVICE_SEVERITY[name] ?? "high", "Exposed service", check.warning, name.toUpperCase());
    else if (check?.note) add("info", "Exposed service", check.note, name.toUpperCase());
  }
  for (const port of host.nmap_structured?.open_ports ?? [])
    if (SENSITIVE_PORTS[port.port])
      add("medium", "Sensitive port", `${SENSITIVE_PORTS[port.port]} is reachable`, `${port.port}/${port.proto}`);
  // Before the engine 1.2, names were guessed without any proof that they belong to the target
  for (const f of host.cloud_buckets ?? []) {
    const used = f.source === "page_reference";
    const own = f.own ?? used;
    const name = `“${f.bucket_name ?? "?"}”`;
    if (f.missing) add("high", "Abandoned storage", `Storage ${name} no longer exists`, f.url, false);
    else if (f.public && (own || used)) add(own ? "high" : "medium", "Cloud storage", `Public storage ${name}`, f.url, own);
  }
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
  for (const f of host.js_secrets ?? []) {
    const internal = f.type === "Internal Endpoint";
    add(internal ? "info" : "high", "Secret in JavaScript", internal && f.match ? `${f.type}: ${f.match}` : f.type, f.source, false);
  }
  const certificate = certificateProblem(host.tls);
  if (certificate) add("medium", "Certificate", certificate);
  for (const f of host.cves ?? []) {
    const severity = severityFromCvss(f.cvss_score ?? f.cvss?.score);
    const confirmed = f.confirmed !== false;
    // The version is unknown, so the host may not be affected
    const capped = !confirmed && (severity === "critical" || severity === "high") ? "medium" : severity;
    add(capped, "CVE", f.id, f.summary, confirmed);
  }
  for (const f of host.cors_findings ?? [])
    add(severityFromName(f.severity, "medium"), "CORS", f.warning ?? "Permissive CORS policy", f.url);
  for (const f of host.http_methods ?? [])
    add(severityFromName(f.severity, "medium"), "HTTP method", f.warning ?? f.method, f.url);
  for (const f of host.open_redirects ?? [])
    add("medium", "Open redirect", `Parameter “${f.parameter ?? "unknown"}”`, f.url);
  // One answer per header or version: joined for each address
  const templates = new Map<string, NonNullable<HostReport["nuclei"]>>();
  for (const f of host.nuclei ?? []) {
    const key = JSON.stringify([f.info?.name, f["matched-at"]]);
    templates.set(key, [...(templates.get(key) ?? []), f]);
  }
  for (const same of templates.values()) {
    const matched = [...new Set(same.map((f) => f["matcher-name"]).filter(Boolean))].join(", ");
    const name = same[0].info?.name ?? "Unnamed template";
    add(severityFromName(same[0].info?.severity, "info"), "Nuclei", matched ? `${name} (${matched})` : name, same[0]["matched-at"]);
  }
  const missing = host.security_headers?.missing ?? [];
  if (missing.length)
    add("low", "Security header", plural(missing.length, "missing security header"), missing.map((h) => h.header).join(", "));
  for (const f of host.cookies ?? [])
    if (f.missing_flags?.length)
      add(f.severity?.toLowerCase() === "high" ? "medium" : "low", "Cookie", `“${f.name}” without ${f.missing_flags.join(", ")}`);
  for (const f of host.http ?? [])
    if (f.status === 200 && f.final_url?.startsWith("http://")) add("low", "No encryption", "Site served without encryption", f.final_url);

  return findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
}
