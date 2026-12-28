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
    expect(findings.map((f) => f.severity)).toEqual(["high", "medium", "info"]);
  });

  it("reads what older reports and the other checks contain", () => {
    const findings = collectFindings({
      cves: [{ id: "CVE-2000-0003", cvss: { score: 9.8 } }],
      takeover: { vulnerable: "potential", warning: "Verify it", cname: "x.example" },
      service_checks: { ftp: { warning: "FTP anonymous login allowed" }, ssh: { warning: null }, smb: null },
      dns_audit: { zone_transfer: { warning: null }, email_security: { spf: { warning: "No SPF" }, dkim: null } },
      jwt_findings: [{ source: "header", issues: ["Never expires"], severity: "MEDIUM" }],
      dom_xss: [{ url: "http://a", context: "param:q" }],
      cloud_buckets: [{ url: "http://b", public: true, severity: "HIGH" }],
      shodan: { "192.0.2.1": { vulns: ["CVE-2000-0003", "CVE-2000-0004"] } },
    });
    expect(findings.map((f) => `${f.severity} ${f.source}`)).toEqual([
      "critical CVE",
      "high DOM XSS",
      "high Exposed service",
      "high Cloud bucket",
      "medium Subdomain takeover",
      "medium JWT",
      "low Email security",
      "info Shodan",
    ]);
  });

  it("does not report a host that is not open to takeover", () => {
    expect(collectFindings({ takeover: { vulnerable: false, cname: null } })).toEqual([]);
  });

  it("does not trust an unknown severity", () => {
    expect(collectFindings({ nuclei: [{ info: { name: "x", severity: "weird" } }] })[0].severity).toBe("info");
  });

  it("flags a CVE whose version was not confirmed", () => {
    expect(collectFindings({ cves: [{ id: "CVE-2000-0002", confirmed: false }] })[0].confirmed).toBe(false);
  });
});

it("maps CVSS scores", () => {
  expect([9.8, 7, 4, 0.1, null].map(severityFromCvss)).toEqual(["critical", "high", "medium", "low", "info"]);
});
