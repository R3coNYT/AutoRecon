import { type ReactNode } from "react";
import { Select } from "../components/Select";
import { Rows, SeverityTag } from "../components/ui";
import { dateTime, plural } from "../lib/format";
import type { Examination, Finding } from "../lib/types";

/** What changed since another scan of the target, and every scan that was kept. */
export function History(props: {
  known: Examination;
  /** The previous scan on the screen, if any */
  version?: string;
  onVersion: (version?: string) => void;
  onAgainst: (version: string) => void;
}) {
  const { scans, comparable, changes } = props.known;
  return (
    <div className="stack">
      <section>
        <div className="section-head">
          <h2>What changed</h2>
          {changes && (
            <div className="compare">
              <label htmlFor="against">Compared with</label>
              <Select
                id="against"
                value={changes.against}
                options={scans
                  .filter((scan) => comparable.includes(scan.id))
                  .map((scan) => ({ value: scan.id, label: dateTime(scan.date) }))}
                onChange={props.onAgainst}
              />
            </div>
          )}
        </div>
        {changes ? (
          <WhatChanged known={props.known} />
        ) : (
          <p className="muted">There is no earlier scan of this target to compare with.</p>
        )}
      </section>
      <section>
        <h2>Previous scans</h2>
        {scans.length === 0 ? (
          <p className="muted">When you scan this target again, the present scan is kept here in full.</p>
        ) : (
          <table className="data">
            <thead>
              <tr>
                <th>Date</th>
                <th>Content</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {scans.map((scan) => (
                <tr key={scan.id}>
                  <td>{dateTime(scan.date)}</td>
                  <td>
                    {scan.hosts > 0 || !scan.error ? plural(scan.hosts, "host") : <span className="muted">{scan.error}</span>}
                    {scan.ai && <span className="tag">AI scan</span>}
                    {scan.partial && <span className="tag">Partial</span>}
                  </td>
                  <td className="row-actions">
                    {scan.id === props.version ? (
                      <span className="muted">On the screen</span>
                    ) : (
                      <button
                        className="button small"
                        aria-label={`View the scan of ${dateTime(scan.date)}`}
                        onClick={() => props.onVersion(scan.id)}
                      >
                        View
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function WhatChanged({ known }: { known: Examination }) {
  const changes = known.changes!;
  const added = known.findings.filter((finding) => finding.key in changes.new);
  const row = (finding: Finding, ...more: ReactNode[]) => [
    <SeverityTag severity={finding.severity} />,
    <>
      <strong>{finding.title}</strong>
      <p className="muted wrap">{finding.where}</p>
    </>,
    <span className="wrap">{finding.host}</span>,
    ...more,
  ];
  const head = ["Severity", "Finding", "Host"];
  const counts: [string, number][] = [
    ["New", added.length],
    ["Still there", changes.known],
    ["No longer found", changes.gone.length],
    ["Not checked again", changes.unchecked.length],
  ];
  return (
    <div className="changes">
      <dl className="counts">
        {counts.map(([name, count]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{count}</dd>
          </div>
        ))}
      </dl>
      {added.length > 0 && (
        <section>
          <h3>New</h3>
          <Rows head={[...head, "In the other scan"]} rows={added.map((finding) => row(finding, changes.new[finding.key] ?? "Not found"))} />
        </section>
      )}
      {changes.gone.length > 0 && (
        <section>
          <h3>No longer found</h3>
          <p className="muted">This scan looked for them again and did not find them.</p>
          <Rows head={head} rows={changes.gone.map((finding) => row(finding))} />
        </section>
      )}
      {changes.unchecked.length > 0 && (
        <section>
          <h3>Not checked again</h3>
          <p className="muted">This scan cannot tell whether they are fixed.</p>
          <Rows head={[...head, "Reason"]} rows={changes.unchecked.map((finding) => row(finding, finding.reason))} />
        </section>
      )}
    </div>
  );
}
