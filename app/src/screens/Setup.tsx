import { Check, LoaderCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { Mark } from "../components/Sidebar";

const STEPS = ["Downloading the engine", "Checking the download", "Preparing Python", "Installing dependencies"];

/** First launch on a computer that has neither the CLI nor the engine. */
export function Setup({ onDone }: { onDone: () => void }) {
  const [step, setStep] = useState(-1);
  const finished = step >= STEPS.length;

  useEffect(() => {
    if (step < 0 || finished) return;
    const timer = setTimeout(() => setStep(step + 1), 900);
    return () => clearTimeout(timer);
  }, [step, finished]);

  return (
    <main className="setup">
      <div>
        <Mark />
        <h1>{finished ? "The engine is ready" : "Install the AutoRecon engine"}</h1>
        <p>
          {finished
            ? "Next, check the scanning tools. Only Nmap is required."
            : "No engine was found on this computer. The app and the CLI use the same one, so if you add the CLI later it will not be installed again."}
        </p>
        {step >= 0 && (
          <ol aria-live="polite">
            {STEPS.map((label, index) => (
              <li key={label} className={index < step ? "done" : index === step ? "running" : ""}>
                {index < step ? (
                  <Check size={15} aria-hidden="true" />
                ) : index === step ? (
                  <LoaderCircle size={15} className="spin" aria-hidden="true" />
                ) : (
                  <span className="dot" />
                )}
                {label}
              </li>
            ))}
          </ol>
        )}
        {finished ? (
          <button className="button primary" onClick={onDone}>
            Continue
          </button>
        ) : (
          step < 0 && (
            <button className="button primary" onClick={() => setStep(0)}>
              Install engine
            </button>
          )
        )}
        <p className="muted">
          Location: <code>C:\Tools\AutoRecon</code>
        </p>
      </div>
    </main>
  );
}
