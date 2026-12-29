import { useState, type FormEvent } from "react";
import { NmapModePicker } from "../components/NmapModePicker";
import { Select } from "../components/Select";
import { Field, Header, Notice } from "../components/ui";
import { message, useBackend } from "../lib/backend";
import type { ImageKind, Settings, SettingsChanges } from "../lib/types";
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

/** Changes that would change something. */
function pending(settings: Settings, changes: SettingsChanges): SettingsChanges {
  return Object.fromEntries(
    Object.entries(changes).filter(([key, value]) =>
      key === "shodanKey" || key === "openaiKey"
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
  const hasOpenaiKey = changes.openaiKey === undefined ? settings.openaiKey : !!changes.openaiKey;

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
              <span>Let ChatGPT run the scan instead of the standard steps</span>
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
                ChatGPT chooses commands that run on this computer, and a scanned site can influence its choices. Scan
                results are sent to OpenAI. Every command is shown during the scan.
              </Notice>
            )}
            {form.ai && (
              <>
                <Secret
                  id="openai"
                  label="OpenAI API key"
                  hint={
                    hasOpenaiKey ? "Stored on this computer only." : "Required. Without it, the standard scan runs."
                  }
                  saved={settings.openaiKey}
                  value={changes.openaiKey}
                  onChange={(openaiKey) => set({ openaiKey })}
                />
                <div className="pair">
                  <Field label="Model" htmlFor="model">
                    <input
                      id="model"
                      className="mono"
                      value={form.model}
                      spellCheck={false}
                      onChange={(e) => set({ model: e.target.value })}
                    />
                  </Field>
                  <Field label="Report language" htmlFor="language">
                    <Select
                      id="language"
                      value={form.language}
                      options={languages(settings.language)}
                      onChange={(language) => set({ language })}
                    />
                  </Field>
                </div>
              </>
            )}
          </section>
          <section>
            <h2>PDF report</h2>
            <Field label="Name" htmlFor="company" hint="Printed on each report.">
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
