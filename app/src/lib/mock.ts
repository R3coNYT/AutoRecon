import examinationsJson from "./examinations.json";
import type { AiModel, AiProvider, Examination, NetworkMap, Plugin, Report, Scope, Settings, Tool } from "./types";

export const scope: Scope = {
  targets: ["https://acme.example/shop", "https://acme.example/admin", "203.0.113.10"],
  credentials: [{ url: "https://acme.example/admin", login: "demo", kind: "password", password: "sample" }],
  technologies: ["Debian 13", "Caddy", "PostgreSQL 16.2"],
  outOfScope: ["https://status.acme.example", "Example Hosting"],
  rules: ["dos", "load", "fuzz", "forms"],
  forbidden: ["DoS, load tests, mass fuzzing", "No order with someone else's email address"],
};

export const logoSample =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='60'%3E%3Crect width='60' height='60' rx='10' fill='%23c0392b'/%3E%3Ctext x='72' y='38' font-family='sans-serif' font-size='24'%3ELogo%3C/text%3E%3C/svg%3E";

/** Sample data for the browser (npm run dev): invented reports on reserved domains and addresses. */
const files: Report["files"] = [
  { name: "report.pdf", size: 1887436 },
  { name: "report.json", size: 421888 },
  { name: "nmap/nmap_acme.example.txt", size: 6144 },
  { name: "nmap/nmap_acme.example.xml", size: 19456 },
  { name: "screenshots/acme.example-443.png", size: 245760 },
  { name: "logs/recon.log", size: 90112 },
];

export const reports: Report[] = [
  {
    id: "acme/acme.example",
    client: "acme",
    target: "acme.example",
    generatedAt: "2026-12-21T16:42:00",
    files,
    scope: {
      ...scope,
      rules: ["Denial of service", "Load tests", "Mass fuzzing", "Form submission"],
      credentials: [{ url: "https://acme.example/admin", login: "demo", state: "ok" }],
      skipped: [{ host: "status.acme.example", reason: "https://status.acme.example is out of scope" }],
    },
    hosts: {
      "acme.example": {
        resolved_ips: ["203.0.113.10"],
        cms: ["WordPress"],
        waf: [],
        risk: {
          score: 72,
          level: "HIGH",
          reasons: [
            "SQL injection confirmed on 1 parameter",
            "2 CVEs confirmed for the detected Apache version",
            "Database port 3306 reachable from the Internet",
            "No DMARC record: email spoofing possible",
          ],
        },
        nmap_structured: {
          open_ports: [
            { port: 22, proto: "tcp", service: "ssh", product: "OpenSSH", version: "8.2p1" },
            { port: 80, proto: "tcp", service: "http", product: "Apache httpd", version: "2.4.49" },
            { port: 443, proto: "tcp", service: "https", product: "Apache httpd", version: "2.4.49" },
            { port: 3306, proto: "tcp", service: "mysql", product: "MySQL", version: null },
          ],
        },
        sqli_findings: [{ url: "https://acme.example/products", parameter: "id" }],
        cves: [
          { id: "CVE-2021-42013", cvss_score: 9.8, confirmed: true, summary: "Path traversal in Apache HTTP Server 2.4.49 and 2.4.50." },
          { id: "CVE-2021-41773", cvss_score: 7.5, confirmed: true, summary: "Path traversal and file disclosure in Apache HTTP Server 2.4.49." },
          { id: "CVE-2020-15778", cvss_score: 7.8, confirmed: false, summary: "Command injection in scp in OpenSSH through 8.3p1." },
        ],
        cors_findings: [{ url: "https://acme.example/api/", severity: "MEDIUM", warning: "Any origin is allowed" }],
        nuclei: [
          { info: { name: "WordPress version disclosure", severity: "info" }, "matched-at": "https://acme.example/readme.html" },
          { info: { name: "Directory listing enabled", severity: "low" }, "matched-at": "https://acme.example/uploads/" },
        ],
        httpx: [
          { url: "https://acme.example", title: "Acme <b>Industries</b>", status_code: 200, webserver: "Apache/2.4.49" },
          { url: "https://acme.example/wp-login.php", title: "Log In", status_code: 200, webserver: "Apache/2.4.49" },
          { url: "http://acme.example", title: "301 Moved Permanently", status_code: 301, webserver: "Apache/2.4.49" },
        ],
        pages: [
          { url: "https://acme.example/", status: 200, title: "Acme <b>Industries</b>", found: "start" },
          { url: "https://acme.example/contact", status: 200, title: "Contact", found: "link" },
          { url: "https://acme.example/products?id=1", status: 200, title: "Products", found: "link" },
          { url: "https://acme.example/careers", status: 200, title: "Careers", found: "sitemap" },
        ],
        web_files: [
          { url: "https://acme.example/catalog.pdf", status: 200, type: "application/pdf", found: "link" },
          { url: "https://acme.example/shop", status: 302, redirects_to: "https://shop.example/", found: "link" },
        ],
        not_visited: ["https://acme.example/news/2019"],
        dir_bruteforce: [{ url: "https://acme.example/backup", status: 403 }],
        robots_sitemap: { sitemap_urls: ["https://acme.example/careers"], disallowed_urls: ["https://acme.example/wp-admin/"] },
        login_forms: [{ page: "https://acme.example/wp-login.php", action: "", method: "post" }],
        screenshots: [{ url: "https://acme.example", screenshot_path: "screenshots/acme.example-443.png" }],
        checks: [
          { name: "Nmap", state: "done" },
          { name: "Nuclei", state: "partial", reason: "Stopped after 15 min: the last checks did not run" },
          { name: "Param discovery", state: "skipped", reason: "arjun is not installed" },
        ],
        theharvester: { emails: ["contact@acme.example"], subdomains: ["mail.acme.example", "old.acme.example"] },
        security_headers: {
          missing: [
            { header: "Content-Security-Policy", desc: "Limits what a page can load and run" },
            { header: "Strict-Transport-Security", desc: "Forces HTTPS on later visits" },
          ],
          present: ["X-Content-Type-Options"],
        },
        cookies: [{ name: "session_id", missing_flags: ["Secure", "SameSite"], severity: "MEDIUM" }],
        tls: { protocol: "TLSv1.3", not_after: "Mar  4 12:00:00 2027 GMT", cert_expired: false },
      },
      "mail.acme.example": {
        resolved_ips: ["203.0.113.25"],
        risk: { score: 21, level: "LOW", reasons: ["No DMARC record: email spoofing possible"] },
        nmap_structured: {
          open_ports: [
            { port: 25, proto: "tcp", service: "smtp", product: "Postfix", version: null },
            { port: 993, proto: "tcp", service: "imaps", product: "Dovecot", version: null },
          ],
        },
      },
      "old.acme.example": {
        resolved_ips: [],
        nmap_structured: { open_ports: [], error: "Nmap scan timed out." },
      },
    },
  },
  {
    id: "acme/203.0.113.0_24",
    client: "acme",
    target: "203.0.113.0/24",
    generatedAt: "2026-12-18T10:05:00",
    partial: true,
    remaining: 3,
    files: files.slice(1, 3),
    hosts: {
      "203.0.113.10": {
        risk: { score: 38, level: "MEDIUM", reasons: ["SSH reachable from the Internet"] },
        nmap_structured: { open_ports: [{ port: 22, proto: "tcp", service: "ssh", product: "OpenSSH", version: "9.6" }] },
      },
    },
  },
  {
    id: "globex/globex.example",
    client: "globex",
    target: "globex.example",
    generatedAt: "2026-12-02T14:20:00",
    files: files.slice(0, 4),
    hosts: {
      "globex.example": {
        resolved_ips: ["203.0.113.80"],
        waf: ["Cloudflare"],
        risk: { score: 44, level: "POTENTIAL", reasons: ["3 CVEs match nginx, but its version is unknown"] },
        nmap_structured: { open_ports: [{ port: 443, proto: "tcp", service: "https", product: "nginx", version: null }] },
      },
    },
  },
  {
    id: "internal-lab/192.168.56.20",
    client: "internal-lab",
    target: "192.168.56.20",
    generatedAt: "2026-11-27T09:12:00",
    files: files.slice(0, 2),
    hosts: {
      "192.168.56.20": {
        resolved_ips: ["192.168.56.20"],
        risk: { score: 8, level: "LOW", reasons: [] },
        nmap_structured: { open_ports: [{ port: 22, proto: "tcp", service: "ssh", product: "OpenSSH", version: "9.9" }] },
      },
    },
  },
];

/** Made by the engine from the reports above. */
export const examinations = examinationsJson as unknown as Record<string, Examination>;

const tool = (name: string, usedFor: string, version: string | null, more: Partial<Tool> = {}): Tool => ({
  name,
  usedFor,
  version,
  installed: !!version,
  required: false,
  aiOnly: false,
  source: version ? null : "19 MB from github.com",
  manual: null,
  ...more,
});

export const tools: Tool[] = [
  tool("Nmap", "Ports and services", "7.95", { required: true }),
  tool("masscan", "Fast port discovery", "1.3.2"),
  tool("httpx", "Web service detection", "1.9.0"),
  tool("nuclei", "Known vulnerabilities", "3.7.1"),
  tool("sqlmap", "SQL injection", "1.10.12"),
  tool("Sublist3r", "Subdomains", null, { installed: true, source: null }),
  tool("arjun", "Hidden parameters", null, { source: "from pypi.org" }),
  tool("gowitness", "Screenshots", null, { source: "48 MB from github.com" }),
  tool("gobuster", "Hidden directories", "3.8.2"),
  tool("Chromium", "DOM XSS", null, { installed: true, source: null }),
  tool("theHarvester", "Emails and public hosts", null, {
    source: null,
    manual: "Follow the instructions of github.com/laramies/theHarvester, then check again.",
  }),
  tool("sslscan", "AI scans", null, { aiOnly: true, source: "3 MB from github.com" }),
];

export const models: Record<AiProvider, AiModel[]> = {
  openai: ["gpt-5.5", "gpt-5", "gpt-4o"].map((id) => ({ id, name: id })),
  claude: [
    { id: "claude-opus-5-6", name: "Claude Opus 5.6" },
    { id: "claude-sonnet-5-6", name: "Claude Sonnet 5.6" },
    { id: "claude-haiku-5-5", name: "Claude Haiku 5.5" },
  ],
};

export const settings: Settings = {
  nmapMode: "auto",
  nmapArgs: "",
  shodanKey: false,
  ai: false,
  aiProvider: "openai",
  openaiKey: false,
  claudeKey: false,
  openaiModel: "gpt-4o",
  claudeModel: "claude-opus-5-6",
  language: "english",
  name: "Example Security",
  images: { logo: logoSample, sign: false },
};

export const plugins: Plugin[] = [
  { id: "mapping", name: "Mapping", description: "Hosts, services and network topology", form: null, screen: "mapping", error: null },
  {
    id: "ping",
    name: "Ping",
    description: "Check that a host answers",
    form: { action: "Ping", fields: [{ name: "target", label: "Host", type: "target", placeholder: "example.com" }] },
    screen: null,
    error: null,
  },
  { id: "whois-lookup", name: "whois-lookup", description: "Added by you", form: null, screen: null, error: null },
];

export const maps: NetworkMap[] = [
  {
    id: "acme/203.0.113.0_24",
    client: "acme",
    target: "203.0.113.0/24",
    hosts: 14,
    generatedAt: Date.parse("2026-12-18T10:30:00"),
    reports: ["203.0.113.0_24", "shop.acme.example"],
    attached: [],
  },
  {
    id: "internal-lab/192.168.56.0_24",
    client: "internal-lab",
    target: "192.168.56.0/24",
    hosts: 5,
    generatedAt: Date.parse("2026-11-27T09:40:00"),
    reports: ["192.168.56.20"],
    attached: [],
  },
];
