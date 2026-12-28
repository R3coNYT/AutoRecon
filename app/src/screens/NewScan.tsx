import { useState, type FormEvent } from "react";
import { NmapModePicker } from "../components/NmapModePicker";
import { Select } from "../components/Select";
import { Field, Header } from "../components/ui";
import { date } from "../lib/format";
import { reports, tools } from "../lib/mock";
import { CHECKS, defaultOptions } from "../lib/options";
import type { NmapMode, ScanRequest } from "../lib/types";
import { validateNmapArgs, validateTarget } from "../lib/validate";

const NEW_CLIENT = "__new__";
const clients = [...new Set(reports.map((report) => report.client))];
const isMissing = (name?: string) => !!name && tools.some((tool) => tool.name === name && !tool.version);

export function NewScan(props: {
  draft: Partial<ScanRequest>;
  busy: boolean;
  onStart: (request: ScanRequest) => void;
  onOpenTools: () => void;
  onOpenScan: () => void;
}) {
  const [client, setClient] = useState(props.draft.client ?? clients[0] ?? NEW_CLIENT);
  const [newClient, setNewClient] = useState("");
  const [target, setTarget] = useState(props.draft.target ?? "");
  const [mode, setMode] = useState<NmapMode>(props.draft.nmapMode ?? "auto");
  const [args, setArgs] = useState(props.draft.nmapArgs ?? "");
  const [options, setOptions] = useState(props.draft.options ?? defaultOptions());
  const [submitted, setSubmitted] = useState(false);

  const clientName = client === NEW_CLIENT ? newClient.trim() : client;
  const clientError = clientName ? null : "Name the client. Results are grouped under it.";
  const targetError = validateTarget(target);
  const previous = reports.find((item) => item.client === clientName && item.target === target.trim());
  const skipped = CHECKS.flatMap((group) => group.options).filter(
    (option) => options[option.key] && isMissing(option.tool),
  );

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setSubmitted(true);
    if (clientError || targetError || (mode === "custom" && validateNmapArgs(args))) return;
    props.onStart({ client: clientName, target: target.trim(), nmapMode: mode, nmapArgs: args.trim(), options });
  };

  return (
    <form className="page" onSubmit={submit} noValidate>
      <Header title="New scan" detail="Only scan systems you are authorized to test." />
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
                    {isMissing(option.tool) && <small>needs {option.tool}</small>}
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
        ) : skipped.length > 0 ? (
          <p>
            {skipped.length === 1 ? "1 check" : `${skipped.length} checks`} will be skipped: tools missing.{" "}
            <button type="button" className="link" onClick={props.onOpenTools}>
              Install them
            </button>
          </p>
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
          <button className="button primary">Start scan</button>
        )}
      </footer>
    </form>
  );
}
