import { useEffect, useState } from "react";
import type { EngineState } from "../App";
import { Header } from "../components/ui";
import { tools } from "../lib/mock";

export function Tools(props: { engine: EngineState; scanning: boolean; onUpdated: () => void }) {
  const [installed, setInstalled] = useState<string[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const { onUpdated } = props;

  useEffect(() => {
    if (!busy) return;
    const timer = setTimeout(() => {
      if (busy === "engine") onUpdated();
      else setInstalled((list) => [...list, busy]);
      setBusy(null);
    }, 1600);
    return () => clearTimeout(timer);
  }, [busy, onUpdated]);

  const outdated = props.engine === "outdated";
  return (
    <div className="page">
      <Header title="Tools" actions={<button className="button">Check again</button>} />
      <div className="scroll">
        <section className="engine">
          <div>
            <h2>
              AutoRecon engine {outdated ? "1.3.0" : "1.4.0"}
              <span className={`tag ${outdated ? "risk-medium" : "risk-low"}`}>
                {outdated ? "Update available" : "Up to date"}
              </span>
            </h2>
            <p>
              Used by the CLI and this app. One copy, in <code>C:\Tools\AutoRecon</code>
            </p>
            {outdated && (
              <p>
                {props.scanning
                  ? "The update is possible once the running scan ends."
                  : "Version 1.4.0 replaces it for both. Your results, settings and plugins are kept."}
              </p>
            )}
          </div>
          {outdated && (
            <button className="button primary" disabled={props.scanning || !!busy} onClick={() => setBusy("engine")}>
              {busy === "engine" ? "Updating…" : "Update engine"}
            </button>
          )}
        </section>
        <table className="data">
          <thead>
            <tr>
              <th>Tool</th>
              <th>Used for</th>
              <th>Version</th>
              <th>
                <span className="sr-only">Action</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {tools.map((tool) => {
              const present = tool.version || installed.includes(tool.name);
              return (
                <tr key={tool.name}>
                  <td>
                    <strong>{tool.name}</strong>
                    {tool.required && <span className="tag">Required</span>}
                  </td>
                  <td>
                    {tool.usedFor}
                    {!present && tool.manual && <p className="muted">{tool.manual}</p>}
                  </td>
                  <td>{present ? (tool.version ?? "Installed") : <span className="missing">Not installed</span>}</td>
                  <td className="row-actions">
                    {!present &&
                      (tool.manual ? (
                        <button className="button small">Open project page</button>
                      ) : (
                        <button className="button small" disabled={!!busy} onClick={() => setBusy(tool.name)}>
                          {busy === tool.name ? "Installing…" : "Install"}
                        </button>
                      ))}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
