import { useEffect, useState } from "react";
import { Header } from "../components/ui";
import { tools } from "../lib/mock";
import type { EngineStatus } from "../lib/types";

/** Sample screen, connected to the engine in the next step of the plan. */
export function Tools(props: { engine: EngineStatus }) {
  const [installed, setInstalled] = useState<string[]>([]);
  const [busy, setBusy] = useState<string | null>(null);

  useEffect(() => {
    if (!busy) return;
    const timer = setTimeout(() => {
      setInstalled((list) => [...list, busy]);
      setBusy(null);
    }, 1600);
    return () => clearTimeout(timer);
  }, [busy]);

  return (
    <div className="page">
      <Header title="Tools" actions={<button className="button">Check again</button>} />
      <div className="scroll">
        <section className="engine">
          <div>
            <h2>
              AutoRecon engine {props.engine.version}
              <span className="tag risk-low">Up to date</span>
            </h2>
            <p>
              Used by the CLI and this app. One copy, in <code>{props.engine.path}</code>
            </p>
          </div>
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
