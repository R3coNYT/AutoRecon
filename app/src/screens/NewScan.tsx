import { useState, type FormEvent } from "react";
import { NmapModePicker } from "../components/NmapModePicker";
import { Select } from "../components/Select";
import { Field, Header, Notice } from "../components/ui";
import { message } from "../lib/backend";
import { date } from "../lib/format";
import { CHECKS, defaultOptions } from "../lib/options";
import type { EngineStatus, Listing, NmapMode, ScanRequest } from "../lib/types";
import { validateNmapArgs, validateTarget } from "../lib/validate";
import { engineProblem } from "./Engine";

const NEW_CLIENT = "__new__";

export function NewScan(props: {
  draft: Partial<ScanRequest>;
  busy: boolean;
  engine: EngineStatus;
  listing: Listing;
  /** Rejects when the scan could not start. */
  onStart: (request: ScanRequest) => Promise<void>;
  onOpenTools: () => void;
  onOpenScan: () => void;
}) {
  const { clients, reports } = props.listing;
  // The engine may have renamed the client to a valid folder name
  const drafted = props.draft.client;
  const [client, setClient] = useState(
    drafted === undefined ? (clients[0] ?? NEW_CLIENT) : clients.includes(drafted) ? drafted : NEW_CLIENT,
  );
  const [newClient, setNewClient] = useState(drafted ?? "");
  const [target, setTarget] = useState(props.draft.target ?? "");
  const [mode, setMode] = useState<NmapMode>(props.draft.nmapMode ?? "auto");
  const [args, setArgs] = useState(props.draft.nmapArgs ?? "");
  const [options, setOptions] = useState(props.draft.options ?? defaultOptions());
  const [submitted, setSubmitted] = useState(false);
  const [starting, setStarting] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const clientName = client === NEW_CLIENT ? newClient.trim() : client;
  const clientError = clientName ? null : "Name the client. Results are grouped under it.";
  const targetError = validateTarget(target);
  const previous = reports.find((item) => item.client === clientName && item.target === target.trim());
  const problem = engineProblem(props.engine);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitted(true);
    if (clientError || targetError || (mode === "custom" && validateNmapArgs(args))) return;
    setStarting(true);
    setFailure(null);
    try {
      await props.onStart({ client: clientName, target: target.trim(), nmapMode: mode, nmapArgs: args.trim(), options });
    } catch (error) {
      setFailure(message(error));
      setStarting(false);
    }
  };

  return (
    <form className="page" onSubmit={submit} noValidate>
      <Header title="New scan" detail="Only scan systems you are authorized to test." />
      {problem && (
        <Notice
          kind="warning"
          action={
            <button type="button" className="button" onClick={props.onOpenTools}>
              Show engine
            </button>
          }
        >
          {problem}
        </Notice>
      )}
      {failure && <Notice kind="error">{failure}</Notice>}
      <div className="scroll">
        <div className="scan-form">
          <section className="form-main">
            <div className="pair">
              <Field label="Client" htmlFor="client">
                <Select
                  id="client"
                  value={client}
                  options={[
                    ...clients.map((name) => ({ value: name, label: name })),
                    { value: NEW_CLIENT, label: "New client…" },
                  ]}
                  onChange={setClient}
                />
              </Field>
              {client === NEW_CLIENT && (
                <Field label="Client name" htmlFor="new-client" error={submitted ? clientError : null}>
                  <input id="new-client" value={newClient} onChange={(e) => setNewClient(e.target.value)} />
                </Field>
              )}
            </div>
            <Field
              label="Target"
              htmlFor="target"
              error={submitted || target.includes("://") ? targetError : null}
              hint={
                previous
                  ? `Scanned on ${date(previous.generatedAt)}. Those results will be archived in backup/.`
                  : "IP address, domain or CIDR range"
              }
            >
              <input
                id="target"
                className="mono target-input"
                value={target}
                placeholder="example.com or 192.168.1.0/24"
                autoComplete="off"
                spellCheck={false}
                autoFocus
                aria-invalid={submitted && !!targetError}
                aria-describedby="target-note"
                onChange={(e) => setTarget(e.target.value)}
              />
            </Field>
            <NmapModePicker mode={mode} args={args} onMode={setMode} onArgs={setArgs} />
          </section>

          <section className="form-checks" aria-label="Checks to run">
            {CHECKS.map((group) => (
              <fieldset key={group.group}>
                <legend>{group.group}</legend>
                {group.options.map((option) => (
                  <label key={option.key} className="check">
                    <input
                      type="checkbox"
                      checked={!!options[option.key]}
                      onChange={(e) => setOptions({ ...options, [option.key]: e.target.checked })}
                    />
                    <span>{option.label}</span>
                  </label>
                ))}
              </fieldset>
            ))}
          </section>
        </div>
      </div>
      <footer className="action-bar">
        {props.busy ? (
          <p>A scan is already running. Wait for it to end or stop it first.</p>
        ) : (
          <p />
        )}
        <label className="check">
          <input
            type="checkbox"
            checked={!!options.pdf}
            onChange={(e) => setOptions({ ...options, pdf: e.target.checked })}
          />
          <span>PDF report</span>
        </label>
        {props.busy ? (
          <button type="button" className="button" onClick={props.onOpenScan}>
            Show running scan
          </button>
        ) : (
          <button className="button primary" disabled={!!problem || starting}>
            {starting ? "Starting…" : "Start scan"}
          </button>
        )}
      </footer>
    </form>
  );
}
