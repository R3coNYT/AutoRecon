import { Search } from "lucide-react";
import { useState } from "react";
import { Header, Notice, RiskTag } from "../components/ui";
import { date } from "../lib/format";
import type { FindingCounts, Report, Risk } from "../lib/types";

function summary(report: Report) {
  const hosts = Object.values(report.hosts);
  const risk = hosts.reduce<Risk | null>(
    (worst, host) => (host.risk && (!worst || host.risk.score > worst.score) ? host.risk : worst),
    null,
  );
  return {
    risk,
    hosts: hosts.length,
    ports: hosts.reduce((sum, host) => sum + (host.nmap_structured?.open_ports?.length ?? 0), 0),
  };
}

const total = (counts: FindingCounts[string] | undefined) =>
  counts ? Object.values(counts).reduce((sum, count) => sum + count, 0) : <span className="muted">–</span>;

const time = (report: Report) => new Date(report.generatedAt ?? 0).getTime() || 0;

export function Results(props: {
  reports: Report[];
  failure: string | null;
  /** Null while the engine counts them, or when it cannot */
  counts: FindingCounts | null;
  onOpen: (id: string) => void;
  onNew: () => void;
}) {
  const [query, setQuery] = useState("");
  const matches = props.reports
    .filter((report) =>
      `${report.client ?? ""} ${report.target}`.toLowerCase().includes(query.trim().toLowerCase()),
    )
    .sort((a, b) => time(b) - time(a));
  const clients = [...new Set(matches.map((report) => report.client))];

  return (
    <div className="page">
      <Header
        title="Results"
        actions={
          <label className="search">
            <Search size={15} aria-hidden="true" />
            <input
              type="search"
              value={query}
              placeholder="Client or target"
              aria-label="Filter by client or target"
              onChange={(e) => setQuery(e.target.value)}
            />
          </label>
        }
      />
      {props.failure && <Notice kind="error">{props.failure}</Notice>}
      <div className="scroll">
        {clients.length === 0 ? (
          <div className="empty">
            <p>{query ? `Nothing matches “${query}”.` : "Finished scans appear here, grouped by client."}</p>
            {!query && (
              <button className="button primary" onClick={props.onNew}>
                New scan
              </button>
            )}
          </div>
        ) : (
          <table className="data results">
            <thead>
              <tr>
                <th>Target</th>
                <th>Risk</th>
                <th className="num">Hosts</th>
                <th className="num">Ports</th>
                <th className="num">Findings</th>
                <th>Scanned</th>
              </tr>
            </thead>
            {clients.map((client) => (
              <tbody key={client ?? ""}>
                <tr className="group">
                  <th colSpan={6} scope="rowgroup">
                    {client ?? "No client"}
                  </th>
                </tr>
                {matches
                  .filter((report) => report.client === client)
                  .map((report) => {
                    const info = summary(report);
                    return (
                      <tr key={report.id} className="clickable" onClick={() => props.onOpen(report.id)}>
                        <td>
                          <button className="row-link mono">{report.target}</button>
                          {report.partial && <span className="tag">Partial</span>}
                          {report.ai && <span className="tag">AI scan</span>}
                          {report.error && <span className="tag risk-high">Unreadable</span>}
                        </td>
                        <td>{info.risk && <RiskTag {...info.risk} />}</td>
                        <td className="num">{info.hosts}</td>
                        <td className="num">{info.ports}</td>
                        <td className="num">{total(props.counts?.[report.id])}</td>
                        <td>{date(report.generatedAt)}</td>
                      </tr>
                    );
                  })}
              </tbody>
            ))}
          </table>
        )}
      </div>
    </div>
  );
}
