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
      return `The installed engine is ${engine.version ? `version ${engine.version}` : "an older version"}. The app needs version ${engine.required} to scan. Your results can still be read. An update keeps your results, settings and plugins.`;
    case "newer":
      return `The installed engine, version ${engine.version}, is newer than this app. Update the app to scan.`;
    case "incomplete":
      return "Part of the Python environment of the engine is missing or damaged. Repairing it keeps your results, settings and plugins.";
    case "missing":
      return "The engine is not installed.";
  }
}

/** In place of a screen that needs an engine this app can run. */
export function Unavailable(props: { title: string; children: ReactNode; action: ReactNode }) {
  return (
    <div className="page">
      <Header title={props.title} />
      <div className="scroll">
        <div className="empty">
          <p>{props.children}</p>
          {props.action}
        </div>
      </div>
    </div>
  );
}
