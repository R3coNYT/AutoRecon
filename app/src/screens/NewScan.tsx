import { useEffect, useState, type FormEvent } from "react";
import { NmapModePicker } from "../components/NmapModePicker";
import { Select } from "../components/Select";
import { Field, Header, Notice } from "../components/ui";
import { message, useBackend } from "../lib/backend";
import { date, plural } from "../lib/format";
import { AI_PROVIDERS, CHECKS, defaultOptions } from "../lib/options";
import { EMPTY_SCOPE, folderName, mainTarget, summary } from "../lib/scope";
import type { EngineStatus, Listing, NmapMode, SavedScope, ScanRequest, Scope, Settings, Tool } from "../lib/types";
import { validateNmapArgs, validateTarget } from "../lib/validate";
import { engineProblem } from "./Engine";
import { ScopeEditor } from "./ScopeEditor";

const NEW_CLIENT = "__new__";
/** Tools of the steps that cannot be turned off */
const ALWAYS_USED = ["masscan", "httpx", "nuclei"];

export function NewScan(props: {
  draft: Partial<ScanRequest>;
  busy: boolean;
  engine: EngineStatus;
  listing: Listing;
  /** Null when they could not be read */
  settings: Settings | null;
  /** Null until they are checked */
  tools: Tool[] | null;
  /** Rejects when the scan could not start. */
  onStart: (request: ScanRequest) => Promise<void>;
  onOpenTools: () => void;
  onOpenSettings: () => void;
  onOpenScan: () => void;
}) {
  const backend = useBackend();
  const { clients, reports } = props.listing;
  // The engine may have renamed the client to a valid folder name
  const drafted = props.draft.client;
  const [client, setClient] = useState(
    drafted === undefined ? (clients[0] ?? NEW_CLIENT) : clients.includes(drafted) ? drafted : NEW_CLIENT,
  );
  const [newClient, setNewClient] = useState(drafted ?? "");
  const [target, setTarget] = useState(props.draft.target ?? "");
  // Those of the settings until the user changes them here, for this scan only
  const [chosenMode, setMode] = useState<NmapMode | undefined>(props.draft.nmapMode);
  const [chosenArgs, setArgs] = useState(props.draft.nmapArgs);
  const mode = chosenMode ?? props.settings?.nmapMode ?? "auto";
  const args = chosenArgs ?? props.settings?.nmapArgs ?? "";
  const [options, setOptions] = useState(props.draft.options ?? defaultOptions());
  const [submitted, setSubmitted] = useState(false);
  const [starting, setStarting] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [scopes, setScopes] = useState<SavedScope[]>([]);
  // Entered before the client or the target, so not saved yet
  const [unsaved, setUnsaved] = useState<Scope | null>(null);
  const [editing, setEditing] = useState(false);

  const usable = props.engine.canScan;
  useEffect(() => {
    if (usable) backend.listScopes().then(setScopes, (error) => setFailure(message(error)));
  }, [backend, usable]);

  const clientName = client === NEW_CLIENT ? newClient.trim() : client;
  const clientError = clientName ? null : "Name the client. Results are grouped under it.";
  const targetError = validateTarget(target);
  const previous = reports.find((item) => item.client === clientName && item.target === target.trim());
  const missing = (name?: string) => props.tools?.some((tool) => tool.name === name && !tool.installed);
  const problem =
    engineProblem(props.engine) ?? (missing("Nmap") ? "Nmap is not installed. No scan can run without it." : null);
  const ai = !!props.settings?.ai;
  const scope =
    unsaved ?? scopes.find((item) => item.client === folderName(clientName) && item.target === target.trim())?.scope;
  const limits = scope && summary(scope);
  const provider = AI_PROVIDERS.find((item) => item.id === props.settings?.aiProvider) ?? AI_PROVIDERS[0];
  const byAi = ai && !!props.settings?.[`${provider.id}Key`];
  // The engine leaves them out too
  const forbidden = (key: string) => !!scope?.rules.includes("fuzz") && (key === "dir_bruteforce" || key === "param_discovery");
  const wanted = CHECKS.flatMap((group) => group.options).filter((option) => options[option.key] && !forbidden(option.key));
  const skipped = [...ALWAYS_USED, ...wanted.map((option) => option.tool)].filter(missing);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSubmitted(true);
    if (clientError || targetError || (!byAi && mode === "custom" && validateNmapArgs(args))) return;
    setStarting(true);
    setFailure(null);
    try {
      if (unsaved) {
        setScopes(await backend.saveScope(clientName, target.trim(), unsaved));
        setUnsaved(null);
      }
      await props.onStart({ client: clientName, target: target.trim(), nmapMode: mode, nmapArgs: args.trim(), options });
    } catch (error) {
      setFailure(message(error));
      setStarting(false);
    }
  };

  const saveScope = async (scope: Scope) => {
    const host = target.trim() || mainTarget(scope) || "";
    if (clientError || validateTarget(host)) setUnsaved(scope);
    else {
      setScopes(await backend.saveScope(clientName, host, scope));
      setUnsaved(null);
    }
    setTarget(host);
    setEditing(false);
  };

  if (editing)
    return (
      <ScopeEditor target={target.trim()} scope={scope ?? EMPTY_SCOPE} onSave={saveScope} onCancel={() => setEditing(false)} />
    );
  return (
    <form className="page" onSubmit={submit} noValidate>
      <Header title="New scan" detail="Only scan systems you are authorized to test." />
      {problem && (
        <Notice
          kind="warning"
          action={
            <button type="button" className="button" onClick={props.onOpenTools}>
              {props.engine.canScan ? "Show tools" : "Show engine"}
            </button>
          }
        >
          {problem}
        </Notice>
      )}
      {failure && <Notice kind="error">{failure}</Notice>}
      {ai && (
        <Notice
          kind={byAi ? "warning" : "info"}
          action={
            <button type="button" className="button" onClick={props.onOpenSettings}>
              Change settings
            </button>
          }
        >
          {byAi
            ? limits
              ? `${provider.name} will run this scan and keep to the scope: it is told the scope and every command it runs is checked. It chooses the commands, so there is no check to select.${
                  scope?.credentials.length ? ` The accounts of the scope and their passwords are sent to ${provider.company}.` : ""
                }`
              : `${provider.name} will run this scan. It chooses the commands, so there is no check to select.`
            : `The AI scan is on but has no ${provider.company} key. The standard scan will run.`}
        </Notice>
      )}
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
            <div className="scope-row">
              <div>
                <strong>Scope</strong>
                <p className="muted">{limits ?? "Targets, accounts, exclusions and forbidden tests"}</p>
              </div>
              <button type="button" className="button" disabled={!usable} onClick={() => setEditing(true)}>
                {limits ? "Edit scope" : "Add a scope"}
              </button>
            </div>
            {!byAi && <NmapModePicker mode={mode} args={args} onMode={setMode} onArgs={setArgs} />}
          </section>

          {!byAi && (
            <section className="form-checks" aria-label="Checks to run">
              {CHECKS.map((group) => (
                <fieldset key={group.group}>
                  <legend>{group.group}</legend>
                  {group.options.map((option) => (
                    <label key={option.key} className="check">
                      <input
                        type="checkbox"
                        checked={!!options[option.key] && !forbidden(option.key)}
                        disabled={forbidden(option.key)}
                        onChange={(e) => setOptions({ ...options, [option.key]: e.target.checked })}
                      />
                      <span>
                        {option.label}
                        {forbidden(option.key) && <small className="muted"> forbidden by the scope</small>}
                        {!forbidden(option.key) && missing(option.tool) && <small className="missing"> needs {option.tool}</small>}
                        {option.key === "shodan" && props.settings?.shodanKey === false && (
                          <small className="muted"> public data only, without a key</small>
                        )}
                      </span>
                    </label>
                  ))}
                </fieldset>
              ))}
            </section>
          )}
        </div>
      </div>
      <footer className="action-bar">
        {props.busy ? (
          <p>A scan is already running. Wait for it to end or stop it first.</p>
        ) : !byAi && skipped.length > 0 ? (
          <p>
            {plural(skipped.length, "step")} will be skipped: {skipped.join(", ")} not installed.{" "}
            <button type="button" className="link" onClick={props.onOpenTools}>
              Show tools
            </button>
          </p>
        ) : (
          <p />
        )}
        {!byAi && (
          <label className="check">
            <input
              type="checkbox"
              checked={!!options.pdf}
              onChange={(e) => setOptions({ ...options, pdf: e.target.checked })}
            />
            <span>PDF report</span>
          </label>
        )}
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
