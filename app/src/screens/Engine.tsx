import type { ReactNode } from "react";
import { Header } from "../components/ui";
import type { EngineStatus } from "../lib/types";

export const ENGINE_LABEL: Record<EngineStatus["state"], string> = {
  current: "Up to date",
  outdated: "Update needed",
  newer: "Newer than the app",
  incomplete: "Incomplete",
  missing: "Not installed",
};

/** Why the engine cannot scan, and what to do. Null when it can. */
export function engineProblem(engine: EngineStatus): string | null {
  switch (engine.state) {
    case "current":
      return null;
    case "outdated":
      return `The installed engine is ${engine.version ? `version ${engine.version}` : "an older version"}. The app needs version ${engine.required} to scan. Your results can still be read.`;
    case "newer":
      return `The installed engine, version ${engine.version}, is newer than this app. Update the app to scan.`;
    case "incomplete":
      return "The Python environment of the engine is missing. Run the AutoRecon installer again to restore it.";
    case "missing":
      return "The engine is not installed.";
  }
}

export function EngineScreen(props: { engine: EngineStatus; onCheck: () => void }) {
  const { engine } = props;
  const problem = engineProblem(engine);
  return (
    <div className="page">
      <Header
        title="Tools"
        actions={
          <button className="button" onClick={props.onCheck}>
            Check again
          </button>
        }
      />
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
          </div>
        </section>
        <p className="muted">
          The app does not check or install the scanning tools yet. A check whose tool is missing is skipped during the
          scan, and the log says so.
        </p>
      </div>
    </div>
  );
}

/** A screen that the app does not offer yet. */
export function Pending(props: { title: string; children: ReactNode }) {
  return (
    <div className="page">
      <Header title={props.title} />
      <div className="scroll">
        <div className="empty">
          <p>{props.children}</p>
        </div>
      </div>
    </div>
  );
}
