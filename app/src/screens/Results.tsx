import { Search } from "lucide-react";
import { useState } from "react";
import { Header, RiskTag } from "../components/ui";
import { collectFindings } from "../lib/findings";
import { date } from "../lib/format";
import type { Report, Risk } from "../lib/types";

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
    findings: hosts.reduce((sum, host) => sum + collectFindings(host).length, 0),
  };
}

export function Results(props: { reports: Report[]; onOpen: (target: string) => void; onNew: () => void }) {
  const [query, setQuery] = useState("");
  const matches = props.reports.filter((report) =>
    `${report.client} ${report.target}`.toLowerCase().includes(query.trim().toLowerCase()),
  );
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
              <tbody key={client}>
                <tr className="group">
                  <th colSpan={6} scope="rowgroup">
                    {client}
                  </th>
                </tr>
                {matches
                  .filter((report) => report.client === client)
                  .map((report) => {
                    const info = summary(report);
                    return (
                      <tr key={report.target} className="clickable" onClick={() => props.onOpen(report.target)}>
                        <td>
                          <button className="row-link mono">{report.target}</button>
                          {report.partial && <span className="tag">Partial</span>}
                        </td>
                        <td>{info.risk && <RiskTag {...info.risk} />}</td>
                        <td className="num">{info.hosts}</td>
                        <td className="num">{info.ports}</td>
                        <td className="num">{info.findings}</td>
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
