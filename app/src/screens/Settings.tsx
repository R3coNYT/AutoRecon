import { useState } from "react";
import { NmapModePicker } from "../components/NmapModePicker";
import { Select } from "../components/Select";
import { Field, Header, Notice } from "../components/ui";
import type { NmapMode } from "../lib/types";
import { validateNmapArgs } from "../lib/validate";

const LANGUAGES = ["English", "French", "Spanish", "German", "Italian", "Portuguese"].map((name) => ({
  value: name,
  label: name,
}));

const saved = {
  mode: "auto" as NmapMode,
  args: "",
  shodan: "",
  ai: false,
  openai: "",
  model: "gpt-4o",
  language: "English",
  company: "",
};

function Secret(props: { id: string; label: string; hint: string; value: string; onChange: (value: string) => void }) {
  const [visible, setVisible] = useState(false);
  return (
    <Field label={props.label} htmlFor={props.id} hint={props.hint}>
      <div className="with-button">
        <input
          id={props.id}
          className="mono"
          type={visible ? "text" : "password"}
          value={props.value}
          autoComplete="off"
          onChange={(e) => props.onChange(e.target.value)}
        />
        <button type="button" className="button" aria-pressed={visible} onClick={() => setVisible(!visible)}>
          {visible ? "Hide" : "Show"}
        </button>
      </div>
    </Field>
  );
}

export function SettingsScreen() {
  const [base, setBase] = useState(saved);
  const [form, setForm] = useState(saved);
  const [confirmAi, setConfirmAi] = useState(false);
  const set = (change: Partial<typeof saved>) => setForm({ ...form, ...change });
  const dirty = JSON.stringify(form) !== JSON.stringify(base);
  const invalid = form.mode === "custom" && !!validateNmapArgs(form.args);

  return (
    <form
      className="page"
      onSubmit={(event) => {
        event.preventDefault();
        setBase(form);
      }}
    >
      <Header title="Settings" detail="Shared with the CLI: a change here applies to both." />
      <div className="scroll">
        <div className="settings">
          <section>
            <h2>Default port scan</h2>
            <NmapModePicker
              mode={form.mode}
              args={form.args}
              onMode={(mode) => set({ mode })}
              onArgs={(args) => set({ args })}
            />
          </section>
          <section>
            <h2>Shodan</h2>
            <Secret
              id="shodan"
              label="API key"
              hint="Without a key, Shodan lookups are skipped."
              value={form.shodan}
              onChange={(shodan) => set({ shodan })}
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
                  hint={form.openai ? "Stored on this computer only." : "Required. Without it, the standard scan runs."}
                  value={form.openai}
                  onChange={(openai) => set({ openai })}
                />
                <div className="pair">
                  <Field label="Model" htmlFor="model">
                    <input id="model" className="mono" value={form.model} onChange={(e) => set({ model: e.target.value })} />
                  </Field>
                  <Field label="Report language" htmlFor="language">
                    <Select
                      id="language"
                      value={form.language}
                      options={LANGUAGES}
                      onChange={(language) => set({ language })}
                    />
                  </Field>
                </div>
              </>
            )}
          </section>
          <section>
            <h2>PDF report</h2>
            <Field label="Name" htmlFor="company" hint="Printed on the cover of each report.">
              <input id="company" value={form.company} onChange={(e) => set({ company: e.target.value })} />
            </Field>
            <div className="file-row">
              <span>Logo</span>
              <span className="muted">logo.png</span>
              <button type="button" className="button small">
                Choose image
              </button>
            </div>
            <div className="file-row">
              <span>Signature</span>
              <span className="muted">sign.png</span>
              <button type="button" className="button small">
                Choose image
              </button>
            </div>
          </section>
        </div>
      </div>
      <footer className="action-bar">
        <p>{dirty ? "Unsaved changes" : ""}</p>
        <button type="button" className="button" disabled={!dirty} onClick={() => setForm(base)}>
          Discard
        </button>
        <button className="button primary" disabled={!dirty || invalid}>
          Save settings
        </button>
      </footer>
    </form>
  );
}
