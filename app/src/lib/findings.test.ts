import { describe, expect, it } from "vitest";
import { collectFindings, severityFromCvss } from "./findings";

describe("collectFindings", () => {
  it("returns nothing for an empty or null-filled report", () => {
    expect(collectFindings({})).toEqual([]);
    expect(collectFindings({ cves: null, nuclei: null, xss_findings: null })).toEqual([]);
  });

  it("merges every source, most severe first", () => {
    const findings = collectFindings({
      cves: [{ id: "CVE-2000-0001", cvss_score: 5, summary: "x", confirmed: true }],
      nuclei: [{ info: { name: "Exposed panel", severity: "info" }, "matched-at": "http://a" }],
      sqli_findings: [{ url: "http://a", parameter: "id" }],
    });
    expect(findings.map((f) => f.severity)).toEqual(["critical", "medium", "info"]);
  });

  it("reads what older reports and the other checks contain", () => {
    const findings = collectFindings({
      cves: [{ id: "CVE-2000-0003", cvss: { score: 9.8 } }],
      takeover: { vulnerable: "potential", warning: "Verify it", cname: "x.example" },
      service_checks: { ftp: { warning: "FTP anonymous login allowed" }, ssh: { warning: null }, smb: null },
      dns_audit: { zone_transfer: { warning: null }, email_security: { spf: { warning: "No SPF" }, dkim: null } },
      jwt_findings: [{ source: "header", issues: ["Never expires"], severity: "MEDIUM" }],
      dom_xss: [{ url: "http://a", context: "param:q" }],
      cloud_buckets: [{ url: "http://b", public: true, source: "page_reference" }, { url: "http://c", public: false }],
      shodan: { "192.0.2.1": { vulns: ["CVE-2000-0003", "CVE-2000-0004"] } },
    });
    expect(findings.map((f) => `${f.severity} ${f.source}`)).toEqual([
      "critical CVE",
      "high DOM XSS",
      "high Exposed service",
      "high Cloud storage",
      "medium JWT",
      "low Subdomain takeover",
      "low Email security",
      "info Shodan",
    ]);
  });

  it("joins the answers of Nuclei and leaves out storage that nothing ties to the target, like the PDF", () => {
    const header = (name: string, port: number) =>
      ({ "matcher-name": name, info: { name: "Missing headers", severity: "info" }, "matched-at": `http://a:${port}` });
    const findings = collectFindings({
      nuclei: [header("csp", 80), header("hsts", 80), header("csp", 443)],
      cloud_buckets: [
        { url: "g", public: true, source: "enumeration", bucket_name: "guess" },
        { url: "u", public: true, source: "page_reference", bucket_name: "vendor", own: false },
        { url: "m", public: false, missing: true, source: "page_reference", bucket_name: "old" },
      ],
    });
    expect(findings.map((f) => `${f.severity} ${f.title}`)).toEqual([
      "high Storage “old” no longer exists",
      "medium Public storage “vendor”",
      "info Missing headers (csp, hsts)",
      "info Missing headers (csp)",
    ]);
  });

  it("does not report a host that is not open to takeover", () => {
    expect(collectFindings({ takeover: { vulnerable: false, cname: null } })).toEqual([]);
  });

  it("does not trust an unknown severity", () => {
    expect(collectFindings({ nuclei: [{ info: { name: "x", severity: "weird" } }] })[0].severity).toBe("info");
  });

  it("lowers a CVE whose version was not confirmed, like the PDF", () => {
    const [finding] = collectFindings({ cves: [{ id: "CVE-2000-0002", cvss_score: 9.8, confirmed: false }] });
    expect([finding.severity, finding.confirmed]).toEqual(["medium", false]);
  });

  it("reports weak settings of a site and its certificate", () => {
    const findings = collectFindings({
      nmap_structured: { open_ports: [{ port: 3306, proto: "tcp", service: "mysql" }] },
      tls: { trusted: false, trust_error: "self-signed" },
      security_headers: { missing: [{ header: "A" }, { header: "B" }] },
      cookies: [{ name: "s", missing_flags: ["Secure"], severity: "HIGH" }, { name: "ok", missing_flags: [] }],
      http: [{ final_url: "http://a/", status: 200 }, { final_url: "https://a/", status: 200 }],
    });
    expect(findings.map((f) => `${f.severity} ${f.source}`)).toEqual([
      "medium Sensitive port", "medium Certificate", "medium Cookie", "low Security header", "low No encryption",
    ]);
  });
});

it("maps CVSS scores", () => {
  expect([9.8, 7, 4, 0.1, null].map(severityFromCvss)).toEqual(["critical", "high", "medium", "low", "info"]);
});
