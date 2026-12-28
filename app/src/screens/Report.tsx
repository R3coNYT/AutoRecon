import { Archive, Braces, ChevronLeft, FileText, Image } from "lucide-react";
import { useEffect, useState } from "react";
import { Header, Notice, RiskTag, SeverityTag, Tabs } from "../components/ui";
import { message, useBackend } from "../lib/backend";
import { collectFindings } from "../lib/findings";
import { date, fileSize, plural } from "../lib/format";
import type { HostReport, Report } from "../lib/types";

type Tab = "overview" | "vulnerabilities" | "web" | "files";

function Overview({ host }: { host: HostReport }) {
  const ports = host.nmap_structured?.open_ports ?? [];
  const facts: [string, string][] = [
    ["Addresses", (host.resolved_ips ?? []).join(", ")],
    ["Technologies", (host.cms ?? []).join(", ")],
    ["Firewall", (host.waf ?? []).join(", ")],
    ["TLS", host.tls?.protocol ?? ""],
  ];
  return (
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
              {!finding.confirmed && <span className="tag">Version not confirmed</span>}
              {finding.detail && <p className="muted wrap">{finding.detail}</p>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Web({ host }: { host: HostReport }) {
  const pages = host.httpx ?? [];
  const missing = host.security_headers?.missing ?? [];
  const cookies = host.cookies ?? [];
  if (pages.length + missing.length + cookies.length === 0)
    return <p className="empty">No web service was found on this host.</p>;
  return (
    <div className="stack">
      {pages.length > 0 && (
        <section>
          <h2>Pages</h2>
          <table className="data">
            <thead>
              <tr>
                <th className="num">Status</th>
                <th>Address</th>
                <th>Title</th>
                <th>Server</th>
              </tr>
            </thead>
            <tbody>
              {pages.map((page, index) => (
                <tr key={index}>
                  <td className="num">{page.status_code}</td>
                  <td className="mono wrap">{page.url}</td>
                  <td>{page.title}</td>
                  <td>{page.webserver}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
      {missing.length > 0 && (
        <section>
          <h2>Missing security headers</h2>
          <table className="data">
            <tbody>
              {missing.map((item) => (
                <tr key={item.header}>
                  <td className="mono">{item.header}</td>
                  <td>{item.desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
      {cookies.length > 0 && (
        <section>
          <h2>Cookies</h2>
          <table className="data">
            <tbody>
              {cookies.map((cookie, index) => (
                <tr key={index}>
                  <td className="mono">{cookie.name}</td>
                  <td>Missing {(cookie.missing_flags ?? []).join(", ") || "nothing"}</td>
                </tr>
              ))}
            </tbody>
          </table>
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
          { id: "web", label: "Web", count: host.httpx?.length ?? 0 },
          { id: "files", label: "Files", count: report.files.length },
        ]}
      />
      <div className="live">
        {names.length > 1 && tab !== "files" && (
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
          {tab === "web" && <Web host={host} />}
          {tab === "files" && <Files files={report.files} onOpen={open} />}
        </div>
      </div>
    </div>
  );
}
