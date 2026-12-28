import { Check, LoaderCircle, X } from "lucide-react";
import { useState } from "react";
import { message, useBackend } from "../lib/backend";
import type { EngineStatus, SetupStep } from "../lib/types";
import type { EngineSetup } from "../lib/useEngineSetup";

const LABELS: Record<SetupStep, string> = {
  engine: "Download the engine",
  python: "Prepare Python",
  packages: "Install the Python packages",
  files: "Put the files in place",
};

const ACTION: Partial<Record<EngineStatus["state"], string>> = {
  missing: "Install engine",
  outdated: "Update engine",
  incomplete: "Repair engine",
};

/** Button that brings the engine to the version of this app, then its progress. */
export function EngineInstaller({ engine, setup }: { engine: EngineStatus; setup: EngineSetup }) {
  const action = ACTION[engine.state];
  const running = setup.status === "running" || setup.status === "stopping";
  const steps = (Object.keys(LABELS) as SetupStep[]).filter(
    (step) => engine.state !== "incomplete" || step === "python" || step === "packages",
  );
  const current = setup.step ? steps.indexOf(setup.step) : 0;

  return (
    <div className="installer">
      {(running || setup.status === "failed") && (
        <ol>
          {steps.map((step, index) => (
            <li key={step} className={index < current ? "done" : index === current ? setup.status : ""}>
              {index < current ? (
                <Check size={15} aria-hidden="true" />
              ) : index > current ? (
                <span className="dot" />
              ) : running ? (
                <LoaderCircle size={15} className="spin" aria-hidden="true" />
              ) : (
                <X size={15} aria-hidden="true" />
              )}
              <span>
                {LABELS[step]}
                {index === current && setup.percent !== null && ` (${setup.percent}%)`}
              </span>
            </li>
          ))}
        </ol>
      )}
      {running && (
        <p className="muted line" role="status">
          {setup.line || "Starting…"}
        </p>
      )}
      {setup.failure && (
        <p className="error" role="alert">
          {setup.failure.message}
        </p>
      )}
      <div className="actions">
        {running ? (
          <button className="button" disabled={setup.status === "stopping"} onClick={setup.stop}>
            {setup.status === "stopping" ? "Stopping…" : "Stop"}
          </button>
        ) : (
          action && (
            <button className="button primary" onClick={() => void setup.start()}>
              {setup.failure ? "Try again" : action}
            </button>
          )
        )}
        {!running && setup.failure?.needsAdmin && engine.canElevate && <RestartAsAdmin />}
      </div>
    </div>
  );
}

/** Windows asks for confirmation before anything happens. */
export function RestartAsAdmin() {
  const backend = useBackend();
  const [error, setError] = useState<string | null>(null);
  return (
    <>
      <button
        className="button"
        onClick={() => {
          setError(null);
          backend.restartAsAdmin().catch((reason) => setError(message(reason)));
        }}
      >
        Restart as administrator
      </button>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </>
  );
}
