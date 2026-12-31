import { Archive, Braces, ChevronLeft, FileText, Image, Search } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { FileViewer } from "../components/FileViewer";
import { Header, Notice, RiskTag, Rows, Tabs } from "../components/ui";
import { message, useBackend } from "../lib/backend";
import { toHandle } from "../lib/findings";
import { dateTime, fileSize, plural } from "../lib/format";
import { incompleteChecks, siteMap, type Address } from "../lib/sitemap";
import type { Decision, Examination, Finding, HostReport, Report, ReportScope } from "../lib/types";
import { Findings } from "./Findings";
import { History } from "./History";

type Tab = "overview" | "vulnerabilities" | "web" | "scope" | "history" | "files";

const CHECK_STATES = { partial: "Incomplete", skipped: "Did not run", failed: "Failed" };

const Mono = ({ text }: { text: string }) => <span className="mono wrap">{text}</span>;

function Overview({ host }: { host: HostReport }) {
  const ports = host.nmap_structured?.open_ports ?? [];
  const facts: [string, string][] = [
    ["Addresses", (host.resolved_ips ?? []).join(", ")],
    ["Technologies", (host.cms ?? []).join(", ")],
    ["Firewall", (host.waf ?? []).join(", ")],
    ["TLS", host.tls?.protocol ?? ""],
    ...(host.dns_audit?.wildcard?.warning ? [["Any subdomain", host.dns_audit.wildcard.warning] as [string, string]] : []),
    ["Certificate", host.tls?.not_after ? `Valid until ${host.tls.not_after}` : ""],
  ];
  const listed = new Set(ports.map((port) => port.port));
  const unconfirmed = [...new Set(Object.values(host.masscan ?? {}).flat())].filter((port) => !listed.has(port));
  const scripts = ports.flatMap((port) => (port.scripts ?? []).map((script) => ({ ...script, port: port.port })));
  const checks = incompleteChecks(host);
  const names = host.theharvester?.subdomains ?? [];
  const emails = host.theharvester?.emails ?? [];
  // Those of the detected versions are findings
  const known = new Set((host.cves ?? []).map((cve) => cve.id));
  const shodan = [...new Set(Object.values(host.shodan ?? {}).flatMap((info) => info?.vulns ?? []))].filter((id) => !known.has(id));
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
      {names.length + emails.length + shodan.length > 0 && (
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
            {shodan.length > 0 && (
              <div>
                <dt>Shodan</dt>
                <dd className="wrap">CVEs that it lists, to confirm by hand: {shodan.join(", ")}</dd>
              </div>
            )}
          </dl>
        </section>
      )}
    </div>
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

/** Reads a scan and what the engine says about it, then shows them. */
export function ReportScreen(props: {
  id: string;
  onBack: () => void;
  onDecided: () => void;
  onAgain: (report: Report) => void;
  onResume: (report: Report) => Promise<void>;
}) {
  const backend = useBackend();
  const { id } = props;
  /** A previous scan of the target, and the one to compare with. By default the last scan, and the one before */
  const [version, setVersion] = useState<string>();
  const [against, setAgainst] = useState<string>();
  const [report, setReport] = useState<Report | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [known, setKnown] = useState<Examination | null>(null);
  const [knownFailure, setKnownFailure] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    backend.readReport(id, version).then(
      (result) => current && setReport(result),
      (error) => current && setFailure(message(error)),
    );
    return () => {
      current = false;
    };
  }, [backend, id, version]);

  useEffect(() => {
    let current = true;
    backend.examine(id, version, against).then(
      (result) => current && setKnown(result),
      (error) => current && setKnownFailure(message(error)),
    );
    return () => {
      current = false;
    };
  }, [backend, id, version, against]);

  const show = (next?: string) => {
    setVersion(next);
    setAgainst(undefined);
    setReport(null);
    setFailure(null);
    setKnown(null);
    setKnownFailure(null);
  };

  if (report)
    return (
      <ReportView
        key={version ?? ""}
        report={report}
        known={known}
        knownFailure={knownFailure}
        version={version}
        onVersion={show}
        onAgainst={setAgainst}
        onDecide={async (finding, state, note) => {
          const against = known?.changes?.against;
          setKnown(await backend.decide(id, { key: finding.key, state, note, version, against }));
          props.onDecided();
        }}
        onBack={props.onBack}
        onAgain={() => props.onAgain(report)}
        onResume={() => props.onResume(report)}
      />
    );
  return (
    <div className="page">
      <Header above={<BackButton onClick={props.onBack} />} title={<span className="mono">{id}</span>} />
      {failure ? (
        <Notice
          kind="error"
          action={
            version && (
              <button className="button small" onClick={() => show()}>
                Back to the last scan
              </button>
            )
          }
        >
          {failure}
        </Notice>
      ) : (
        <p className="empty">Reading the report…</p>
      )}
    </div>
  );
}

const score = (report: Report, name: string) => report.hosts[name]?.risk?.score ?? 0;

export function ReportView(props: {
  report: Report;
  /** Null until the engine has answered */
  known: Examination | null;
  knownFailure: string | null;
  /** Set for a previous scan */
  version?: string;
  onVersion: (version?: string) => void;
  onAgainst: (version: string) => void;
  onDecide: (finding: Finding, state: Decision, note: string) => Promise<void>;
  onBack: () => void;
  onAgain: () => void;
  onResume: () => Promise<void>;
}) {
  const { report, known, version } = props;
  const backend = useBackend();
  const [failure, setFailure] = useState<string | null>(null);
  const [viewing, setViewing] = useState<string | null>(null);
  const [preparing, setPreparing] = useState(false);
  const names = Object.keys(report.hosts);
  // Start with what matters most
  const [selected, setSelected] = useState(() =>
    names.reduce((worst, name) => (score(report, name) > score(report, worst) ? name : worst), names[0]),
  );
  const [tab, setTab] = useState<Tab>(names.length > 0 ? "overview" : "files");
  const host: HostReport = report.hosts[selected] ?? {};
  const has = (name: string) => report.files.some((file) => file.name === name);
  const byAi = names.length === 0 && has("ai_scan/ai_report.pdf");
  /** The engine can write the PDF of the last scan from its report.json */
  const canPrepare = !version && !byAi && !report.error && has("report.json");
  const pdf = byAi ? "ai_scan/ai_report.pdf" : has("report.pdf") || canPrepare ? "report.pdf" : null;

  const open = (name: string) => {
    setFailure(null);
    setViewing(name);
  };
  const openPdf = async () => {
    setFailure(null);
    if (canPrepare) {
      setPreparing(true);
      try {
        await backend.preparePdf(report.id);
      } catch (error) {
        setFailure(message(error));
        // An older PDF is better than none
        if (!has("report.pdf")) return setPreparing(false);
      }
      setPreparing(false);
    }
    setViewing(pdf);
  };

  if (viewing)
    return (
      <FileViewer
        id={report.id}
        version={version}
        name={viewing}
        title={report.target}
        warning={failure}
        onClose={() => setViewing(null)}
      />
    );

  const findings = known?.findings.filter((finding) => finding.host === selected) ?? [];
  return (
    <div className="page">
      <Header
        above={<BackButton onClick={props.onBack} />}
        title={<span className="mono">{report.target}</span>}
        detail={
          <>
            {report.client && <span>{report.client}</span>}
            <span>{dateTime(report.generatedAt)}</span>
            <span>{plural(names.length, "host")}</span>
          </>
        }
        actions={
          <>
            <button className="button" onClick={props.onAgain}>
              Scan again
            </button>
            <button
              className="button"
              onClick={() => {
                setFailure(null);
                backend.openItem(report.id).catch((error) => setFailure(message(error)));
              }}
            >
              Open folder
            </button>
            <button className="button primary" disabled={!pdf || preparing} title={pdf ? undefined : "This scan has no PDF"} onClick={() => void openPdf()}>
              {preparing ? "Preparing…" : "PDF report"}
            </button>
          </>
        }
      />
      {version && (
        <Notice
          kind="info"
          action={
            <button className="button small" onClick={() => props.onVersion()}>
              Back to the last scan
            </button>
          }
        >
          This is a previous scan, kept in an archive.
        </Notice>
      )}
      {failure && <Notice kind="error">{failure}</Notice>}
      {report.error && <Notice kind="error">{report.error} The other files of the scan are listed below.</Notice>}
      {names.length > 0 && props.knownFailure && (
        <Notice kind="error">The findings cannot be shown. {props.knownFailure}</Notice>
      )}
      {known?.problem && <Notice kind="warning">{known.problem}</Notice>}
      {report.ai && <Notice kind="info">An AI drove this scan. Its report is in the files, under ai_scan/.</Notice>}
      {report.partial && (
        <Notice
          kind="warning"
          action={
            !version && report.remaining != null && (
              <button
                className="button small"
                onClick={() => {
                  setFailure(null);
                  props.onResume().catch((error) => setFailure(message(error)));
                }}
              >
                Finish the scan
              </button>
            )
          }
        >
          This scan was stopped before the end.{" "}
          {report.remaining ? `${names.length} of ${plural(names.length + report.remaining, "host")} are finished.` : "Only finished hosts are listed."}
        </Notice>
      )}
      <Tabs
        label="Report sections"
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "overview", label: "Overview" },
          { id: "vulnerabilities", label: "Vulnerabilities", count: known ? findings.filter(toHandle).length : undefined },
          { id: "web", label: "Web", count: siteMap(host).length },
          ...(report.scope ? [{ id: "scope" as const, label: "Scope" }] : []),
          { id: "history", label: "History", count: known?.scans.length },
          { id: "files", label: "Files", count: report.files.length },
        ]}
      />
      <div className="live">
        {names.length > 1 && ["overview", "vulnerabilities", "web"].includes(tab) && (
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
          {tab === "vulnerabilities" &&
            (known ? (
              <Findings key={selected} findings={findings} known={known} onDecide={props.onDecide} />
            ) : (
              <p className="empty">{props.knownFailure ? "Nothing to show." : "Reading the findings…"}</p>
            ))}
          {tab === "web" && <Web key={selected} host={host} onOpen={open} />}
          {tab === "scope" && report.scope && <ScopeView scope={report.scope} />}
          {tab === "history" &&
            (known ? (
              <History known={known} version={version} onVersion={props.onVersion} onAgainst={props.onAgainst} />
            ) : (
              <p className="empty">{props.knownFailure ? "Nothing to show." : "Reading the previous scans…"}</p>
            ))}
          {tab === "files" && <Files files={report.files} onOpen={open} />}
        </div>
      </div>
    </div>
  );
}

const BackButton = ({ onClick }: { onClick: () => void }) => (
  <button className="link back" onClick={onClick}>
    <ChevronLeft size={15} aria-hidden="true" /> Results
  </button>
);
