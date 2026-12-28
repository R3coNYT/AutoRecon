import { validateNmapArgs } from "../lib/validate";
import { NMAP_MODES } from "../lib/options";
import type { NmapMode } from "../lib/types";
import { Field } from "./ui";

export function NmapModePicker(props: {
  mode: NmapMode;
  args: string;
  onMode: (mode: NmapMode) => void;
  onArgs: (args: string) => void;
}) {
  const error = validateNmapArgs(props.args);
  return (
    <fieldset className="modes">
      <legend>Port scan</legend>
      <div className="mode-list">
        {NMAP_MODES.map((mode) => (
          <label key={mode.value} className="mode">
            <input
              type="radio"
              name="nmap-mode"
              checked={props.mode === mode.value}
              onChange={() => props.onMode(mode.value)}
            />
            <span>
              <strong>{mode.label}</strong>
              <small>{mode.description}</small>
            </span>
          </label>
        ))}
      </div>
      {props.mode === "custom" && (
        <Field
          label="Nmap arguments"
          htmlFor="nmap-args"
          error={error}
          hint={
            <>
              Runs <code>nmap {props.args.trim() ? `${props.args.trim()} ` : ""}-oX &lt;file&gt; &lt;target&gt;</code>
            </>
          }
        >
          <input
            id="nmap-args"
            className="mono"
            value={props.args}
            placeholder="Leave empty for Nmap's defaults"
            spellCheck={false}
            aria-invalid={!!error}
            aria-describedby="nmap-args-note"
            onChange={(e) => props.onArgs(e.target.value)}
          />
        </Field>
      )}
    </fieldset>
  );
}
