import type { EngineState } from "../App";
import type { Outcome } from "../lib/simulator";

/** Mockup only: lets the reviewer reach every state. Removed once the engine is connected. */
export function MockupBar(props: {
  engine: EngineState;
  onEngine: (engine: EngineState) => void;
  outcome: Outcome;
  onOutcome: (outcome: Outcome) => void;
}) {
  return (
    <div className="mockup-bar">
      <strong>Mockup, sample data</strong>
      <label>
        Shared engine
        <select value={props.engine} onChange={(e) => props.onEngine(e.target.value as EngineState)}>
          <option value="current">Already installed, up to date</option>
          <option value="outdated">Already installed, outdated</option>
          <option value="missing">Not installed</option>
        </select>
      </label>
      <label>
        Next scan
        <select value={props.outcome} onChange={(e) => props.onOutcome(e.target.value as Outcome)}>
          <option value="completed">Completes</option>
          <option value="no_hosts">Finds no host</option>
          <option value="failed">Engine crashes</option>
        </select>
      </label>
    </div>
  );
}
