import { ChevronRight } from "lucide-react";
import { Fragment, useId, useState } from "react";
import { SeverityTag } from "../components/ui";
import { message, useBackend } from "../lib/backend";
import { DECISIONS, decisionLabel, setAside } from "../lib/findings";
import { chance } from "../lib/format";
import type { Decision, Examination, Finding } from "../lib/types";

type OnDecide = (finding: Finding, state: Decision, note: string) => Promise<void>;

/** The findings of a host. Each one opens on what it means, how to fix it, and what was decided. */
export function Findings(props: { findings: Finding[]; known: Examination; onDecide: OnDecide }) {
  const [open, setOpen] = useState<string | null>(null);
  if (props.findings.length === 0) return <p className="empty">No vulnerability was found on this host.</p>;
  const groups = [
    { title: null, items: props.findings.filter((finding) => !setAside(finding)) },
    { title: "Set aside", items: props.findings.filter(setAside) },
  ];
  return (
    <table className="data findings">
      <thead>
        <tr>
          <th>Severity</th>
          <th>Finding</th>
          <th>Type</th>
        </tr>
      </thead>
      {groups.map(
        ({ title, items }) =>
          items.length > 0 && (
            <tbody key={title}>
              {title && (
                <tr className="group">
                  <th colSpan={3} scope="rowgroup">
                    {title}
                  </th>
                </tr>
              )}
              {items.map((finding) => {
                const shown = open === finding.key;
                const isNew = finding.key in (props.known.changes?.new ?? {});
                return (
                  <Fragment key={finding.key}>
                    <tr className="clickable" onClick={() => setOpen(shown ? null : finding.key)}>
                      <td>
                        <SeverityTag severity={finding.severity} />
                      </td>
                      <td>
                        <button className="row-link" aria-expanded={shown}>
                          <ChevronRight size={15} aria-hidden="true" />
                          <strong>{finding.title}</strong>
                        </button>
                        {isNew && <span className="tag sev-info">New</span>}
                        {finding.state ? (
                          <span className="tag">{decisionLabel(finding.state)}</span>
                        ) : (
                          !finding.confirmed && <span className="tag">To confirm by hand</span>
                        )}
                        {finding.where && <p className="muted wrap under">{finding.where}</p>}
                      </td>
                      <td>{finding.category}</td>
                    </tr>
                    {shown && (
                      <tr className="detail">
                        <td colSpan={3}>
                          <Detail finding={finding} known={props.known} onDecide={props.onDecide} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          ),
      )}
    </table>
  );
}

function Detail({ finding, known, onDecide }: { finding: Finding; known: Examination; onDecide: OnDecide }) {
  const backend = useBackend();
  const [failure, setFailure] = useState<string | null>(null);
  const advice = known.advice[finding.category];
  const { labels } = known;
  const link = (url: string, text = url) => (
    <button
      key={url}
      className="link wrap"
      title={url}
      onClick={() => {
        setFailure(null);
        backend.openLink(url).catch((error) => setFailure(message(error)));
      }}
    >
      {text}
    </button>
  );
  return (
    <div className="finding">
      <div className="advice">
        {finding.evidence && <p className="mono evidence">{finding.evidence}</p>}
        {advice && (
          <div lang={labels.lang} className="advice">
            <p>{advice.meaning}</p>
            <h3>{labels.fix}</h3>
            <ol>
              {advice.steps.map((step) => (
                <li key={step}>{step}</li>
              ))}
              {finding.fix && <li lang="en">{finding.fix}</li>}
            </ol>
            {advice.example && (
              <figure>
                <figcaption>
                  {labels.example} ({advice.example.for})
                </figcaption>
                <pre>{advice.example.code}</pre>
              </figure>
            )}
            <h3>{labels.check}</h3>
            <p>{advice.check}</p>
          </div>
        )}
        {finding.links.length > 0 && (
          <>
            <h3>References</h3>
            <div className="links">{finding.links.map((url) => link(url))}</div>
          </>
        )}
        {failure && (
          <p className="error" role="alert">
            {failure}
          </p>
        )}
      </div>
      <Review key={`${finding.state}/${finding.note}`} finding={finding} onDecide={onDecide} />
      {finding.cves && finding.cves.length > 0 && (
        <table className="data cves">
          <thead>
            <tr>
              <th>CVE</th>
              <th className="num">CVSS</th>
              <th className="num" title="Probability that it is used in attacks within 30 days, by FIRST">Attack risk</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            {finding.cves.map((cve) => (
              <tr key={cve.id}>
                <td>{link(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`, cve.id)}</td>
                <td className="num">
                  <span className={`tag sev-${cve.severity}`}>{cve.score?.toFixed(1) ?? "None"}</span>
                </td>
                <td className="num">{cve.epss == null ? "" : chance(cve.epss)}</td>
                <td>
                  {cve.exploited && <span className="tag sev-critical">Used in real attacks</span>}
                  {cve.fix && <span className="tag sev-low">Fix available</span>}
                  <p>{cve.summary}</p>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Review({ finding, onDecide }: { finding: Finding; onDecide: OnDecide }) {
  const id = useId();
  const [note, setNote] = useState(finding.note);
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const save = async (state: Decision) => {
    setSaving(true);
    setFailure(null);
    try {
      await onDecide(finding, state, note.trim());
    } catch (error) {
      setFailure(message(error));
    }
    setSaving(false);
  };
  return (
    <section className="review" aria-label="Decision">
      <h3>Decision</h3>
      {finding.reopened && (
        <p className="missing">
          It was set to “{decisionLabel(finding.reopened)}”, but it has become more serious since. Look at it again.
        </p>
      )}
      <div className="choices">
        {DECISIONS.map((decision) => (
          <button
            key={decision.id}
            className="choice"
            aria-pressed={finding.state === decision.id}
            disabled={saving}
            onClick={() => void save(finding.state === decision.id ? "" : decision.id)}
          >
            <strong>{decision.label}</strong>
            <small>{decision.hint}</small>
          </button>
        ))}
      </div>
      <div className="field">
        <label htmlFor={id}>Note</label>
        <textarea
          id={id}
          rows={3}
          maxLength={2000}
          value={note}
          placeholder="Why, who, until when"
          onChange={(e) => setNote(e.target.value)}
        />
      </div>
      {note.trim() !== finding.note && (
        <button className="button small" disabled={saving} onClick={() => void save(finding.state)}>
          Save note
        </button>
      )}
      <p className="hint" role="status">
        {saving ? "Saving…" : "Kept for the next scans of this target, and shown in the PDF report."}
      </p>
      {failure && (
        <p className="error" role="alert">
          {failure}
        </p>
      )}
    </section>
  );
}
