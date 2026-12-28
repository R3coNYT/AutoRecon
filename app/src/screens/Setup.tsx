import { EngineInstaller } from "../components/EngineInstaller";
import { Mark } from "../components/Sidebar";
import type { EngineStatus } from "../lib/types";
import type { EngineSetup } from "../lib/useEngineSetup";

/** First launch on a computer that has neither the CLI nor the engine. */
export function Setup(props: { engine: EngineStatus; setup: EngineSetup; onCheck: () => void; onDone: () => void }) {
  const { engine, setup } = props;
  const busy = setup.status === "running" || setup.status === "stopping";
  return (
    <main className="setup">
      <div>
        <Mark />
        {setup.status === "done" ? (
          <>
            <h1>The engine is ready</h1>
            <p>Next, check the scanning tools. Only Nmap is required.</p>
            <button className="button primary" autoFocus onClick={props.onDone}>
              Continue
            </button>
          </>
        ) : (
          <>
            <h1>Install the AutoRecon engine</h1>
            <p>
              No engine was found on this computer. The app and the CLI use the same one, so if you add the CLI later it
              will not be installed again.
            </p>
            <EngineInstaller engine={engine} setup={setup} />
            <p className="muted">
              Location: <code>{engine.path}</code>. Needs an Internet connection and a few minutes.
            </p>
            {!busy && (
              <button className="link" onClick={props.onCheck}>
                Check again
              </button>
            )}
          </>
        )}
      </div>
    </main>
  );
}
