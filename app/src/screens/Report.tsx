import { Archive, Braces, ChevronLeft, FileText, Image, Search } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Header, Notice, RiskTag, SeverityTag, Tabs } from "../components/ui";
import { message, useBackend } from "../lib/backend";
import { collectFindings } from "../lib/findings";
import { date, fileSize, plural } from "../lib/format";
import { incompleteChecks, siteMap, type Address } from "../lib/sitemap";
import type { HostReport, Report, ReportScope } from "../lib/types";

type Tab = "overview" | "vulnerabilities" | "web" | "scope" | "files";

const CHECK_STATES = { partial: "Incomplete", skipped: "Did not run", failed: "Failed" };

const Mono = ({ text }: { text: string }) => <span className="mono wrap">{text}</span>;

function Rows(props: { head: string[]; rows: ReactNode[][] }) {
  return (
    <table className="data">
      <thead>
        <tr>
          {props.head.map((title) => (
            <th key={title}>{title}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {props.rows.map((cells, index) => (
          <tr key={index}>
            {cells.map((cell, column) => (
              <td key={column}>{cell}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Overview({ host }: { host: HostReport }) {
  const ports = host.nmap_structured?.open_ports ?? [];
  const facts: [string, string][] = [
    ["Addresses", (host.resolved_ips ?? []).join(", ")],
    ["Technologies", (host.cms ?? []).join(", ")],
    ["Firewall", (host.waf ?? []).join(", ")],
    ["TLS", host.tls?.protocol ?? ""],
    ["Certificate", host.tls?.not_after ? `Valid until ${host.tls.not_after}` : ""],
  ];
  const listed = new Set(ports.map((port) => port.port));
  const unconfirmed = [...new Set(Object.values(host.masscan ?? {}).flat())].filter((port) => !listed.has(port));
  const scripts = ports.flatMap((port) => (port.scripts ?? []).map((script) => ({ ...script, port: port.port })));
  const checks = incompleteChecks(host);
  const names = host.theharvester?.subdomains ?? [];
  const emails = host.theharvester?.emails ?? [];
  return (
    <div className="stack">
      <div className="overview">
        <section>
          <h2>Open ports</h2>
          {host.nmap_structured?.error && <Notice kind="error">{host.nmap_structured.error}</Notice>}
          {ports.length > 0 ? (
            <table className="data">
              <thead>
                <tr>
                  <th className="num">Port</th>
                  <th>Service</th>
                  <th>Software</th>
                </tr>
              </thead>
              <tbody>
                {ports.map((port) => (
                  <tr key={`${port.port}/${port.proto}`}>
                    <td className="num mono">
                      {port.port}/{port.proto}
                    </td>
                    <td>{port.service}</td>
                    <td>
                      {port.product ?? "Unknown"} {port.version ?? <span className="muted">version unknown</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            !host.nmap_structured?.error && <p className="muted">No open port was found.</p>
          )}
          {unconfirmed.length > 0 && (
            <p className="muted">Seen by Masscan, not confirmed by Nmap: {unconfirmed.join(", ")}</p>
          )}
        </section>
        <section>
          <h2>Risk {host.risk ? <RiskTag {...host.risk} /> : <span className="muted">not scored</span>}</h2>
          {host.risk?.reasons && host.risk.reasons.length > 0 ? (
            <ul className="reasons">
              {host.risk.reasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
          ) : (
            <p className="muted">Nothing raised the score of this host.</p>
          )}
          <dl className="facts">
            {facts.map(([name, value]) => (
              <div key={name}>
                <dt>{name}</dt>
                <dd>{value || <span className="muted">Not detected</span>}</dd>
              </div>
            ))}
          </dl>
        </section>
      </div>
      {checks.length > 0 && (
        <section>
          <h2>Not fully checked</h2>
          <Rows
            head={["Check", "Result", "Reason"]}
            rows={checks.map((check) => [check.name, CHECK_STATES[check.state], check.reason])}
          />
        </section>
      )}
      {scripts.length > 0 && (
        <section>
          <h2>Nmap scripts</h2>
          <Rows
            head={["Port", "Script", "Answer"]}
            rows={scripts.map((script) => [script.port, <Mono text={script.name} />, <Mono text={script.output} />])}
          />
        </section>
      )}
      {names.length + emails.length > 0 && (
        <section>
          <h2>Public information</h2>
          <dl className="facts">
            <div>
              <dt>Emails</dt>
              <dd className="wrap">{emails.join(", ") || "None"}</dd>
            </div>
            <div>
              <dt>Names</dt>
              <dd className="wrap">{names.join(", ") || "None"}</dd>
            </div>
          </dl>
        </section>
      )}
    </div>
  );
}

function Vulnerabilities({ host }: { host: HostReport }) {
  const findings = collectFindings(host);
  if (findings.length === 0) return <p className="empty">No vulnerability was found on this host.</p>;
  return (
    <table className="data">
      <thead>
        <tr>
          <th>Severity</th>
          <th>Type</th>
          <th>Finding</th>
        </tr>
      </thead>
      <tbody>
        {findings.map((finding, index) => (
          <tr key={index}>
            <td>
              <SeverityTag severity={finding.severity} />
            </td>
            <td>{finding.source}</td>
            <td>
              <strong>{finding.title}</strong>
              {!finding.confirmed && <span className="tag">To confirm by hand</span>}
              {finding.detail && <p className="muted wrap">{finding.detail}</p>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const FEW = 200;

/** Every address the scan knows, with a filter: a site can have hundreds. */
function Pages({ addresses }: { addresses: Address[] }) {
  const [query, setQuery] = useState("");
  const [all, setAll] = useState(false);
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const matches = addresses.filter((page) => {
    const text = `${page.url} ${page.status ?? "not visited"} ${page.about} ${page.found.join(" ")}`.toLowerCase();
    return words.every((word) => text.includes(word));
  });
  const shown = all ? matches : matches.slice(0, FEW);
  return (
    <section>
      <div className="section-head">
        <h2>
          Pages found <span className="tab-count">{addresses.length}</span>
        </h2>
        <label className="search">
          <Search size={15} aria-hidden="true" />
          <input
            type="search"
            value={query}
            placeholder="Address, title or status"
            aria-label="Filter pages by address, title or status"
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
      </div>
      {matches.length === 0 ? (
        <p className="muted">{query ? `Nothing matches “${query}”.` : "No page was found."}</p>
      ) : (
        <table className="data">
          <thead>
            <tr>
              <th className="num">Status</th>
              <th>Address</th>
              <th>Title or content</th>
              <th>Found by</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((page) => (
              <tr key={page.url}>
                <td className="num">{page.status ?? <span className="muted">Not visited</span>}</td>
                <td className="mono wrap">{page.url}</td>
                <td className="wrap">{page.about}</td>
                <td>{page.found.map((found) => found.charAt(0).toUpperCase() + found.slice(1)).join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {shown.length < matches.length && (
        <button className="button small" onClick={() => setAll(true)}>
          Show all {matches.length} pages
        </button>
      )}
    </section>
  );
}

function Web({ host, onOpen }: { host: HostReport; onOpen: (name: string) => void }) {
  const addresses = siteMap(host);
  const services = host.httpx ?? [];
  const missing = host.security_headers?.missing ?? [];
  const cookies = host.cookies ?? [];
  const forms = host.login_forms ?? [];
  const parameters = (host.param_discovery ?? []).filter((item) => item.parameters?.length);
  const screenshots = (host.screenshots ?? []).filter((shot) => shot.screenshot_path);
  if (addresses.length + missing.length + cookies.length === 0)
    return <p className="empty">No web service was found on this host.</p>;
  const section = (title: string, head: string[], rows: ReactNode[][]) =>
    rows.length > 0 && (
      <section>
        <h2>{title}</h2>
        <Rows head={head} rows={rows} />
      </section>
    );
  return (
    <div className="stack">
      {addresses.length > 0 && <Pages addresses={addresses} />}
      {section(
        "Screenshots",
        ["Page", "Image"],
        screenshots.map((shot) => [
          <Mono text={shot.url} />,
          <button className="button small" onClick={() => onOpen(shot.screenshot_path!)}>
            Open image
          </button>,
        ]),
      )}
      {section(
        "Web servers",
        ["Address", "Server"],
        services.filter((page) => page.webserver).map((page) => [<Mono text={page.url} />, page.webserver]),
      )}
      {section(
        "Login forms",
        ["Page", "Sends to", "Method"],
        forms.map((form) => [<Mono text={form.page ?? ""} />, form.action || "Same page", form.method?.toUpperCase()]),
      )}
      {section(
        "Hidden parameters",
        ["Address", "Parameters"],
        parameters.map((item) => [<Mono text={item.url} />, <Mono text={item.parameters!.join(", ")} />]),
      )}
      {section(
        "Missing security headers",
        ["Header", "Effect"],
        missing.map((item) => [<Mono text={item.header} />, item.desc]),
      )}
      {section(
        "Cookies",
        ["Name", "Missing protections"],
        cookies.map((cookie) => [<Mono text={cookie.name} />, (cookie.missing_flags ?? []).join(", ") || "None"]),
      )}
    </div>
  );
}

const ACCOUNT_STATES = { ok: "Signed in", failed: "Failed", unused: "Not used" };

/** What was agreed before the scan, and what came of it. */
function ScopeView({ scope }: { scope: ReportScope }) {
  const list = (title: string, items: string[] | undefined, none?: string) =>
    (items?.length || none) && (
      <section>
        <h2>{title}</h2>
        {items?.length ? (
          <ul className="reasons">
            {items.map((item) => (
              <li key={item} className="wrap">
                {item}
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">{none}</p>
        )}
      </section>
    );
  return (
    <div className="stack">
      <div className="scope-lists">
        {list("Targets", scope.targets, "No list: the target and its subdomains.")}
        {list("Out of scope", scope.outOfScope, "Nothing was excluded.")}
        {list("Known technologies", scope.technologies)}
        {list("Forbidden", scope.forbidden)}
        {list("Left out by the scan", scope.rules)}
      </div>
      {!!scope.credentials?.length && (
        <section>
          <h2>Accounts</h2>
          <Rows
            head={["Login", "Page", "Result"]}
            rows={scope.credentials.map((account) => [
              account.login,
              <Mono text={account.url} />,
              <>
                {ACCOUNT_STATES[account.state]}
                {account.reason && <p className="muted">{account.reason}</p>}
              </>,
            ])}
          />
        </section>
      )}
      {!!scope.skipped?.length && (
        <section>
          <h2>Hosts left out</h2>
          <Rows head={["Host", "Reason"]} rows={scope.skipped.map((item) => [<Mono text={item.host} />, item.reason])} />
        </section>
      )}
    </div>
  );
}

function fileIcon(name: string) {
  if (/\.(png|jpe?g|gif|webp)$/i.test(name)) return Image;
  if (/\.json$/i.test(name)) return Braces;
  return /\.zip$/i.test(name) ? Archive : FileText;
}

function Files({ files, onOpen }: { files: Report["files"]; onOpen: (name: string) => void }) {
  if (files.length === 0) return <p className="empty">This scan has no file.</p>;
  return (
    <table className="data">
      <tbody>
        {files.map((file) => {
          const Icon = fileIcon(file.name);
          return (
            <tr key={file.name} className="clickable" onClick={() => onOpen(file.name)}>
              <td>
                <button className="row-link mono">
                  <Icon size={15} aria-hidden="true" /> {file.name}
                </button>
              </td>
              <td className="num">{fileSize(file.size)}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** Reads a report, then shows it. */
export function ReportScreen(props: { id: string; onBack: () => void; onAgain: (report: Report) => void }) {
  const backend = useBackend();
  const { id } = props;
  const [report, setReport] = useState<Report | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    backend.readReport(id).then(
      (result) => current && setReport(result),
      (error) => current && setFailure(message(error)),
    );
    return () => {
      current = false;
    };
  }, [backend, id]);

  if (report) return <ReportView report={report} onBack={props.onBack} onAgain={() => props.onAgain(report)} />;
  return (
    <div className="page">
      <Header above={<BackButton onClick={props.onBack} />} title={<span className="mono">{id}</span>} />
      {failure ? <Notice kind="error">{failure}</Notice> : <p className="empty">Reading the report…</p>}
    </div>
  );
}

const BackButton = ({ onClick }: { onClick: () => void }) => (
  <button className="link back" onClick={onClick}>
    <ChevronLeft size={15} aria-hidden="true" /> Results
  </button>
);

const score = (report: Report, name: string) => report.hosts[name]?.risk?.score ?? 0;

export function ReportView(props: { report: Report; onBack: () => void; onAgain: () => void }) {
  const { report } = props;
  const backend = useBackend();
  const [failure, setFailure] = useState<string | null>(null);
  const open = (file?: string) => {
    setFailure(null);
    backend.openItem(report.id, file).catch((error) => setFailure(message(error)));
  };
  const pdf = report.files.find((file) => /^[^/]+\.pdf$/i.test(file.name));
  const names = Object.keys(report.hosts);
  // Start with what matters most
  const [selected, setSelected] = useState(() =>
    names.reduce((worst, name) => (score(report, name) > score(report, worst) ? name : worst), names[0]),
  );
  const [tab, setTab] = useState<Tab>(names.length > 0 ? "overview" : "files");
  const host: HostReport = report.hosts[selected] ?? {};

  return (
    <div className="page">
      <Header
        above={<BackButton onClick={props.onBack} />}
        title={<span className="mono">{report.target}</span>}
        detail={
          <>
            {report.client && <span>{report.client}</span>}
            <span>{date(report.generatedAt)}</span>
            <span>{plural(names.length, "host")}</span>
          </>
        }
        actions={
          <>
            <button className="button" onClick={props.onAgain}>
              Scan again
            </button>
            <button className="button" onClick={() => open()}>
              Open folder
            </button>
            <button className="button primary" disabled={!pdf} onClick={() => open(pdf?.name)}>
              Open PDF
            </button>
          </>
        }
      />
      {failure && <Notice kind="error">{failure}</Notice>}
      {report.error && <Notice kind="error">{report.error} The other files of the scan are listed below.</Notice>}
      {report.ai && <Notice kind="info">ChatGPT drove this scan. Its report is in the files, under ai_scan/.</Notice>}
      {report.partial && (
        <Notice kind="warning">This scan was stopped before the end. Only finished hosts are listed.</Notice>
      )}
      <Tabs
        label="Report sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "overview", label: "Overview" },
          { id: "vulnerabilities", label: "Vulnerabilities", count: collectFindings(host).length },
          { id: "web", label: "Web", count: siteMap(host).length },
          ...(report.scope ? [{ id: "scope" as const, label: "Scope" }] : []),
          { id: "files", label: "Files", count: report.files.length },
        ]}
      />
      <div className="live">
        {names.length > 1 && tab !== "files" && tab !== "scope" && (
          <ul className="host-list" aria-label="Hosts">
            {names.map((name) => {
              const risk = report.hosts[name].risk;
              return (
                <li key={name}>
                  <button aria-current={name === selected || undefined} onClick={() => setSelected(name)}>
                    <span className="mono truncate">{name}</span>
                    <span className="host-meta">{risk ? <RiskTag {...risk} /> : "Not scored"}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
        <div className="scroll" role="tabpanel">
          {tab === "overview" && <Overview host={host} />}
          {tab === "vulnerabilities" && <Vulnerabilities host={host} />}
          {tab === "web" && <Web key={selected} host={host} onOpen={open} />}
          {tab === "scope" && report.scope && <ScopeView scope={report.scope} />}
          {tab === "files" && <Files files={report.files} onOpen={open} />}
        </div>
      </div>
    </div>
  );
}
