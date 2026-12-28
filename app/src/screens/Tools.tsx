import { Fragment } from "react";
import { EngineInstaller, RestartAsAdmin } from "../components/EngineInstaller";
import { Header, Notice } from "../components/ui";
import type { EngineStatus, Tool } from "../lib/types";
import type { EngineSetup } from "../lib/useEngineSetup";
import { jobActive, type JobState } from "../lib/useJob";
import { ENGINE_LABEL, engineProblem } from "./Engine";

export function Tools(props: {
  engine: EngineStatus;
  setup: EngineSetup;
  /** Null until they are checked */
  tools: Tool[] | null;
  checking: boolean;
  failure: string | null;
  job: JobState;
  onCheck: () => void;
  onInstall: (tool: string) => void;
  onStop: () => void;
}) {
  const { engine, tools, job } = props;
  const problem = engineProblem(engine);
  const busy = jobActive(job);
  const installing = job.request?.action === "install" ? job.request.tool : null;

  return (
    <div className="page">
      <Header
        title="Tools"
        actions={
          <button className="button" disabled={props.checking} onClick={props.onCheck}>
            {props.checking ? "Checking…" : "Check again"}
          </button>
        }
      />
      {props.failure && <Notice kind="error">{props.failure}</Notice>}
      <div className="scroll">
        <section className="engine">
          <div>
            <h2>
              AutoRecon engine {engine.version}
              <span className={`tag ${problem ? "risk-medium" : "risk-low"}`}>{ENGINE_LABEL[engine.state]}</span>
            </h2>
            <p>
              Used by the CLI and this app. One copy, in <code>{engine.path}</code>
            </p>
            {problem && <p>{problem}</p>}
            {problem && engine.state !== "newer" && <EngineInstaller engine={engine} setup={props.setup} />}
            {!problem && !engine.writable && (
              <>
                <p>Your account cannot write in this folder, so scans and installations will fail.</p>
                {engine.canElevate && <RestartAsAdmin />}
              </>
            )}
          </div>
        </section>
        {!tools && props.checking && <p className="muted">Checking the scanning tools…</p>}
        {tools && (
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
                const current = installing === tool.name;
                return (
                  <Fragment key={tool.name}>
                    <tr>
                      <td>
                        <strong>{tool.name}</strong>
                        {tool.required && <span className="tag">Required</span>}
                      </td>
                      <td>
                        {tool.usedFor}
                        {!tool.installed && (
                          <p className="muted">{tool.manual ?? tool.source}</p>
                        )}
                      </td>
                      <td>
                        {tool.installed ? (tool.version ?? "Installed") : <span className="missing">Not installed</span>}
                      </td>
                      <td className="row-actions">
                        {current && busy ? (
                          <button className="button small" disabled={job.status === "stopping"} onClick={props.onStop}>
                            {job.status === "stopping" ? "Stopping…" : "Stop"}
                          </button>
                        ) : (
                          !tool.installed &&
                          tool.source && (
                            <button
                              className="button small"
                              aria-label={`Install ${tool.name}`}
                              disabled={busy}
                              onClick={() => props.onInstall(tool.name)}
                            >
                              Install
                            </button>
                          )
                        )}
                      </td>
                    </tr>
                    {current && (busy || job.status === "failed") && (
                      <tr className="detail">
                        <td colSpan={4}>
                          {busy ? (
                            <p className="muted" role="status">
                              Installing… {job.lines.at(-1)}
                            </p>
                          ) : (
                            <p className="error" role="alert">
                              {job.reason}
                            </p>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
