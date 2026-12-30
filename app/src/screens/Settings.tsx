import { useEffect, useState, type FormEvent } from "react";
import { NmapModePicker } from "../components/NmapModePicker";
import { Select } from "../components/Select";
import { Field, Header, Notice } from "../components/ui";
import { message, useBackend } from "../lib/backend";
import { AI_PROVIDERS } from "../lib/options";
import type { AiModel, AiProvider, ImageKind, Settings, SettingsChanges } from "../lib/types";
import { validateNmapArgs } from "../lib/validate";

const LANGUAGES = ["English", "French", "Spanish", "German", "Italian", "Portuguese"];

function languages(current: string) {
  const names = LANGUAGES.some((name) => name.toLowerCase() === current) ? LANGUAGES : [...LANGUAGES, current];
  return names.map((name) => ({ value: name.toLowerCase(), label: name }));
}

/** The saved key is never shown: the interface only knows that there is one. */
function Secret(props: {
  id: string;
  label: string;
  /** Shown while there is no key */
  hint: string;
  saved: boolean;
  /** Undefined: unchanged. Empty: removed. */
  value: string | undefined;
  onChange: (value: string | undefined) => void;
}) {
  const [visible, setVisible] = useState(false);
  const removing = props.saved && props.value === "";
  return (
    <Field
      label={props.label}
      htmlFor={props.id}
      hint={
        removing
          ? "This key will be removed when you save."
          : props.saved
            ? "A key is saved on this computer. Type another one to replace it."
            : props.hint
      }
    >
      <div className="with-button">
        <input
          id={props.id}
          className="mono"
          type={visible ? "text" : "password"}
          value={props.value ?? ""}
          placeholder={props.saved && !removing ? "••••••••••••••••" : undefined}
          autoComplete="off"
          spellCheck={false}
          aria-describedby={`${props.id}-note`}
          onChange={(e) => props.onChange(e.target.value || undefined)}
        />
        {props.value ? (
          <button type="button" className="button" aria-pressed={visible} onClick={() => setVisible(!visible)}>
            {visible ? "Hide" : "Show"}
          </button>
        ) : (
          props.saved && (
            <button type="button" className="button" onClick={() => props.onChange(removing ? undefined : "")}>
              {removing ? "Keep" : "Remove"}
            </button>
          )
        )}
      </div>
    </Field>
  );
}

/** The models that the saved key can use. The usual ones, and why, when they cannot be read. */
function ModelField(props: {
  id: AiProvider;
  value: string;
  /** Read again after each save: the key may be another one */
  settings: Settings;
  onChange: (model: string) => void;
}) {
  const backend = useBackend();
  const { id, settings } = props;
  const [models, setModels] = useState<AiModel[] | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  useEffect(() => {
    let current = true;
    setFailure(null);
    backend.listModels(id).then(
      (found) => current && setModels(found),
      (error) => current && setFailure(message(error)),
    );
    return () => {
      current = false;
    };
  }, [backend, id, settings]);

  const saved = settings[`${id}Model`];
  const options = (models ?? []).map(({ id: value, name }) => ({ value, label: name }));
  for (const value of new Set([saved, props.value]))
    if (!options.some((option) => option.value === value)) options.unshift({ value, label: value });
  const hint = failure
    ? `The list of models cannot be read. ${failure}`
    : !models
      ? "Reading the list of models…"
      : !settings[`${id}Key`] && "Save a key to see every model that it can use.";
  return (
    <Field label="Model" htmlFor={`${id}-model`} hint={hint}>
      <Select id={`${id}-model`} value={props.value} options={options} onChange={props.onChange} />
    </Field>
  );
}

/** Changes that would change something. */
function pending(settings: Settings, changes: SettingsChanges): SettingsChanges {
  return Object.fromEntries(
    Object.entries(changes).filter(([key, value]) =>
      key === "shodanKey" || key === "openaiKey" || key === "claudeKey"
        ? value !== undefined && !(value === "" && !settings[key])
        : value !== settings[key as keyof Settings],
    ),
  );
}

export function SettingsScreen(props: { settings: Settings; onSaved: (settings: Settings) => void }) {
  const backend = useBackend();
  const { settings } = props;
  const [changes, setChanges] = useState<SettingsChanges>({});
  const [confirmAi, setConfirmAi] = useState(false);
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const form = { ...settings, ...changes };
  const set = (change: SettingsChanges) => setChanges({ ...changes, ...change });
  const todo = pending(settings, changes);
  // Arguments that are not used are not worth an error
  if (form.nmapMode !== "custom") delete todo.nmapArgs;
  const dirty = Object.keys(todo).length > 0;
  const invalid = form.nmapMode === "custom" && !!validateNmapArgs(form.nmapArgs);

  const run = async (work: () => Promise<Settings | null>) => {
    setFailure(null);
    try {
      const saved = await work();
      if (saved) props.onSaved(saved);
      return true;
    } catch (error) {
      setFailure(message(error));
      return false;
    }
  };
  const save = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    if (await run(() => backend.saveSettings(todo))) setChanges({});
    setSaving(false);
  };

  return (
    <form className="page" onSubmit={save} noValidate>
      <Header title="Settings" detail="Shared with the CLI: a change here applies to both." />
      {failure && <Notice kind="error">{failure}</Notice>}
      <div className="scroll">
        <div className="settings">
          <section>
            <h2>Default port scan</h2>
            <NmapModePicker
              mode={form.nmapMode}
              args={form.nmapArgs}
              onMode={(nmapMode) => set({ nmapMode })}
              onArgs={(nmapArgs) => set({ nmapArgs })}
            />
          </section>
          <section>
            <h2>Shodan</h2>
            <Secret
              id="shodan"
              label="API key"
              hint="Without a key, only the public database of Shodan is used: ports and CVEs, without the details."
              saved={settings.shodanKey}
              value={changes.shodanKey}
              onChange={(shodanKey) => set({ shodanKey })}
            />
          </section>
          <section>
            <h2>AI scan</h2>
            <label className="check">
              <input
                type="checkbox"
                checked={form.ai || confirmAi}
                onChange={(e) => {
                  setConfirmAi(e.target.checked);
                  if (!e.target.checked) set({ ai: false });
                }}
              />
              <span>Let an AI run the scan instead of the standard steps</span>
            </label>
            {confirmAi && !form.ai && (
              <Notice
                kind="warning"
                action={
                  <button
                    type="button"
                    className="button"
                    onClick={() => {
                      set({ ai: true });
                      setConfirmAi(false);
                    }}
                  >
                    I understand, turn on
                  </button>
                }
              >
                The AI chooses commands that run on this computer, and a scanned site can influence its choices. Scan
                results, and the scope with its passwords, are sent to the company of the AI in use: OpenAI or Anthropic.
                Every command is shown during the scan.
              </Notice>
            )}
            {form.ai && (
              <>
                <fieldset className="modes">
                  <legend>AI in use</legend>
                  <div className="mode-list">
                    {AI_PROVIDERS.map(({ id, name, company }) => {
                      const key = changes[`${id}Key`];
                      const hasKey = key === undefined ? settings[`${id}Key`] : !!key;
                      const used = form.aiProvider === id;
                      return (
                        <div key={id} className="provider">
                          <label className="mode">
                            <input
                              type="radio"
                              name="ai-provider"
                              checked={used}
                              onChange={() => set({ aiProvider: id })}
                            />
                            <span>
                              <strong>{name}</strong>
                              <small>
                                {used
                                  ? hasKey
                                    ? `Used by AI scans. Results are sent to ${company}.`
                                    : "Needs a key. Without it, the standard scan runs."
                                  : hasKey
                                    ? "Ready, not in use"
                                    : "Not in use"}
                              </small>
                            </span>
                          </label>
                          <div className="provider-fields" role="group" aria-label={name}>
                            <Secret
                              id={id}
                              label={`${company} API key`}
                              hint="Stored on this computer only."
                              saved={settings[`${id}Key`]}
                              value={key}
                              onChange={(value) => set({ [`${id}Key`]: value })}
                            />
                            <ModelField
                              id={id}
                              value={form[`${id}Model`]}
                              settings={settings}
                              onChange={(model) => set({ [`${id}Model`]: model })}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </fieldset>
              </>
            )}
          </section>
          <section>
            <h2>Reports</h2>
            <Field
              label="Report language"
              htmlFor="language"
              hint="For the reports of AI scans, and for how to fix each finding (in French or in English)."
            >
              <Select
                id="language"
                value={form.language}
                options={languages(settings.language)}
                onChange={(language) => set({ language })}
              />
            </Field>
            <Field label="Name" htmlFor="company" hint="Printed on each PDF report.">
              <input id="company" value={form.name} onChange={(e) => set({ name: e.target.value })} />
            </Field>
            {(["logo", "sign"] as ImageKind[]).map((kind) => (
              <div className="file-row" key={kind}>
                <span>{kind === "logo" ? "Logo" : "Signature"}</span>
                {typeof settings.images[kind] === "string" ? (
                  <img
                    className="preview"
                    src={settings.images[kind]}
                    alt={kind === "logo" ? "Current logo" : "Current signature"}
                  />
                ) : (
                  <span className="muted">{settings.images[kind] ? "Added, but it cannot be shown" : "None"}</span>
                )}
                <button
                  type="button"
                  className="button small"
                  aria-label={`Choose the ${kind === "logo" ? "logo" : "signature"} image`}
                  onClick={() => void run(() => backend.chooseImage(kind))}
                >
                  {settings.images[kind] ? "Replace image" : "Choose image"}
                </button>
              </div>
            ))}
          </section>
        </div>
      </div>
      <footer className="action-bar">
        <p>{dirty ? "Unsaved changes" : ""}</p>
        <button type="button" className="button" disabled={!dirty || saving} onClick={() => setChanges({})}>
          Discard
        </button>
        <button className="button primary" disabled={!dirty || invalid || saving}>
          {saving ? "Saving…" : "Save settings"}
        </button>
      </footer>
    </form>
  );
}
