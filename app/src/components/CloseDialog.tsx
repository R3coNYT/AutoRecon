import { useEffect, useRef, useState } from "react";
import { message, useBackend } from "../lib/backend";

/** Asks before closing the window while something is running. */
export function CloseDialog({ scanning }: { scanning: boolean }) {
  const backend = useBackend();
  const dialog = useRef<HTMLDialogElement>(null);
  const [closing, setClosing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const listening = backend.onCloseRequested(() => {
      if (!dialog.current?.open) dialog.current?.showModal();
    });
    return () => void listening.then((stop) => stop());
  }, [backend]);

  const quit = async () => {
    setClosing(true);
    try {
      await backend.quit();
    } catch (reason) {
      setError(message(reason));
      setClosing(false);
    }
  };

  return (
    <dialog ref={dialog} aria-labelledby="close-title" onCancel={(event) => closing && event.preventDefault()}>
      <h2 id="close-title">Stop the {scanning ? "scan" : "current task"} and close?</h2>
      <p>
        {scanning
          ? "A scan is running. Closing AutoRecon stops it. Finished hosts are kept in a partial report."
          : "A plugin or an installation is running. Closing AutoRecon stops it."}
      </p>
      {error && <p className="error">{error}</p>}
      <div className="actions">
        <button className="button" autoFocus disabled={closing} onClick={() => dialog.current?.close()}>
          Keep running
        </button>
        <button className="button danger" disabled={closing} onClick={() => void quit()}>
          {closing ? "Stopping…" : "Stop and close"}
        </button>
      </div>
    </dialog>
  );
}
