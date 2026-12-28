import type { EngineState } from "../App";
import { Select } from "./Select";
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
      <label htmlFor="mock-engine">Shared engine</label>
      <Select
        id="mock-engine"
        value={props.engine}
        options={[
          { value: "current", label: "Already installed, up to date" },
          { value: "outdated", label: "Already installed, outdated" },
          { value: "missing", label: "Not installed" },
        ]}
        onChange={props.onEngine}
      />
      <label htmlFor="mock-outcome">Next scan</label>
      <Select
        id="mock-outcome"
        value={props.outcome}
        options={[
          { value: "completed", label: "Completes" },
          { value: "no_hosts", label: "Finds no host" },
          { value: "failed", label: "Engine crashes" },
        ]}
        onChange={props.onOutcome}
      />
    </div>
  );
}
