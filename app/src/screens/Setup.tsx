import { Mark } from "../components/Sidebar";
import type { EngineStatus } from "../lib/types";

/** The computer has neither the CLI nor the engine. */
export function Setup(props: { engine: EngineStatus; onCheck: () => void }) {
  return (
    <main className="setup">
      <div>
        <Mark />
        <h1>The AutoRecon engine is not installed</h1>
        <p>
          The app and the CLI share one engine. This version of the app cannot install it yet: install the CLI first,
          then check again.
        </p>
        <button className="button primary" onClick={props.onCheck}>
          Check again
        </button>
        <p className="muted">
          Expected in <code>{props.engine.path}</code>
        </p>
      </div>
    </main>
  );
}
