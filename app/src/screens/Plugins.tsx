import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Select } from "../components/Select";
import { Field, Header, Notice } from "../components/ui";
import { message, useBackend } from "../lib/backend";
import { date } from "../lib/format";
import type { JobRequest, NetworkMap, Plugin } from "../lib/types";
import { jobActive, type JobState } from "../lib/useJob";
import { validateTarget } from "../lib/validate";

interface JobProps {
  job: JobState;
  /** Rejects when the job could not start. */
  onRun: (request: JobRequest) => Promise<void>;
  onStop: () => void;
}

/** What a job wrote, following its last line. */
function Output({ job, children }: { job: JobState; children?: ReactNode }) {
  const box = useRef<HTMLPreElement>(null);
  useEffect(() => {
    if (box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [job.lines.length]);
  return (
    <>
      {job.status === "failed" && <Notice kind="error">{job.reason}</Notice>}
      {job.status === "cancelled" && <Notice kind="info">Stopped.</Notice>}
      {job.status === "completed" && children}
      {(jobActive(job) || job.lines.length > 0) && (
        <pre className="output" ref={box} tabIndex={0} aria-label="Output">
          {job.lines.join("\n") || "Starting…"}
        </pre>
      )}
    </>
  );
}

/** The main button of a form, which becomes Stop while its job runs. */
function RunButton(props: { job: JobState; mine: boolean; label: string; disabled: boolean; onStop: () => void }) {
  if (props.mine && jobActive(props.job))
    return (
      <button type="button" className="button" disabled={props.job.status === "stopping"} onClick={props.onStop}>
        {props.job.status === "stopping" ? "Stopping…" : "Stop"}
      </button>
    );
  return <button className="button primary" disabled={props.disabled || jobActive(props.job)}>{props.label}</button>;
}

const Busy = ({ job, mine }: { job: JobState; mine: boolean }) =>
  jobActive(job) && !mine ? <p className="muted">Another plugin or an installation is running. Wait for it to end.</p> : null;

function PluginForm({ plugin, job, onRun, onStop }: { plugin: Plugin } & JobProps) {
  const { action, fields } = plugin.form!;
  const [values, setValues] = useState<Record<string, string>>({});
  const [failure, setFailure] = useState<string | null>(null);
  const mine = job.request?.action === "plugin" && job.request.id === plugin.id;
  const errors = fields.map((field) => (field.type === "target" ? validateTarget(values[field.name] ?? "") : null));

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (errors.some(Boolean)) return;
    setFailure(null);
    try {
      await onRun({
        action: "plugin",
        id: plugin.id,
        values: Object.fromEntries(fields.map(({ name }) => [name, (values[name] ?? "").trim()])),
      });
    } catch (error) {
      setFailure(message(error));
    }
  };

  return (
    <div className="panel">
      <h2>{plugin.name}</h2>
      <form className="inline-form" onSubmit={submit} noValidate>
        {fields.map((field, index) => (
          <Field
            key={field.name}
            label={field.label}
            htmlFor={`${plugin.id}-${field.name}`}
            error={values[field.name] ? errors[index] : null}
          >
            <input
              id={`${plugin.id}-${field.name}`}
              className={field.type === "target" ? "mono" : undefined}
              value={values[field.name] ?? ""}
              placeholder={field.placeholder}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => setValues({ ...values, [field.name]: e.target.value })}
            />
          </Field>
        ))}
        <RunButton job={job} mine={mine} label={action} disabled={errors.some(Boolean)} onStop={onStop} />
      </form>
      <Busy job={job} mine={mine} />
      {failure && <Notice kind="error">{failure}</Notice>}
      {mine && <Output job={job} />}
    </div>
  );
}

const NEW_CLIENT = "__new__";
/** Same as safe_name() in core/scan_prep.py */
const folder = (name: string) => name.trim().replace(/[^a-zA-Z0-9._-]/gu, "_");

function MapRow(props: { map: NetworkMap; onAttach: (report: string) => void; onOpen: () => void }) {
  const { map } = props;
  const [choosing, setChoosing] = useState(false);
  const [report, setReport] = useState(map.reports[0]);
  const same = map.id === `${map.client}/${map.reports[0]}`;
  const attached = map.attached.length > 0 && (!same || map.attached.includes(map.reports[0]));
  return (
    <>
      <tr>
        <td className="mono">{map.target}</td>
        <td>{map.client}</td>
        <td className="num">{map.hosts ?? "?"}</td>
        <td>{date(map.generatedAt)}</td>
        <td className="row-actions">
          <button className="button small" onClick={props.onOpen}>
            Open map
          </button>
          <button
            className="button small"
            disabled={attached || !map.reports.length}
            title={map.reports.length ? undefined : "This client has no PDF report yet"}
            aria-expanded={same || !map.reports.length ? undefined : choosing}
            onClick={() => (same ? props.onAttach(map.reports[0]) : setChoosing(!choosing))}
          >
            {attached ? "Added to report" : "Add to report PDF"}
          </button>
        </td>
      </tr>
      {choosing && !attached && (
        <tr className="detail">
          <td colSpan={5}>
            <div className="inline-form">
              <Field label="Report" htmlFor={`report-${map.id}`} hint="No report has the same target as this map.">
                <Select
                  id={`report-${map.id}`}
                  value={report}
                  options={map.reports.map((name) => ({ value: name, label: name }))}
                  onChange={setReport}
                />
              </Field>
              <button className="button" onClick={() => props.onAttach(report)}>
                Add to this report
              </button>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function Mapping({ clients, job, onRun, onStop }: { clients: string[] } & JobProps) {
  const backend = useBackend();
  const [maps, setMaps] = useState<NetworkMap[] | null>(null);
  const known = [...new Set([...clients, ...(maps ?? []).map((map) => map.client)])];
  const [chosen, setChosen] = useState<string | null>(null);
  const [newClient, setNewClient] = useState("");
  const [target, setTarget] = useState("");
  const [failure, setFailure] = useState<string | null>(null);

  const mine = job.request?.action === "map";
  const active = jobActive(job);
  const selected = chosen ?? known[0] ?? NEW_CLIENT;
  const client = selected === NEW_CLIENT ? newClient.trim() : selected;
  const error = validateTarget(target);
  const existing = maps?.find((map) => map.id === `${folder(client)}/${folder(target)}`);

  const attempt = useCallback(async (work: () => Promise<unknown>) => {
    setFailure(null);
    try {
      await work();
    } catch (reason) {
      setFailure(message(reason));
    }
  }, []);
  // Again once a map is made
  useEffect(() => {
    if (!active) void attempt(async () => setMaps(await backend.listMaps()));
  }, [backend, active, attempt]);

  return (
    <div className="panel">
      <h2>Map a network</h2>
      <form
        className="inline-form"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          if (error || !client) return;
          void attempt(() => onRun({ action: "map", client, target: target.trim(), replace: !!existing }));
        }}
      >
        <Field label="Client" htmlFor="map-client">
          <Select
            id="map-client"
            value={selected}
            options={[
              ...known.map((name) => ({ value: name, label: name })),
              { value: NEW_CLIENT, label: "New client…" },
            ]}
            onChange={setChosen}
          />
        </Field>
        {selected === NEW_CLIENT && (
          <Field label="Client name" htmlFor="map-new-client">
            <input id="map-new-client" value={newClient} onChange={(e) => setNewClient(e.target.value)} />
          </Field>
        )}
        <Field label="Target" htmlFor="map-target" error={target ? error : null}>
          <input
            id="map-target"
            className="mono"
            value={target}
            placeholder="192.168.1.0/24"
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => setTarget(e.target.value)}
          />
        </Field>
        <RunButton
          job={job}
          mine={mine}
          label={existing ? "Replace map" : "Start mapping"}
          disabled={!!error || !client || !maps}
          onStop={onStop}
        />
      </form>
      {existing && !active && (
        <Notice kind="warning">The map made on {date(existing.generatedAt)} will be erased.</Notice>
      )}
      <Busy job={job} mine={mine} />
      {failure && <Notice kind="error">{failure}</Notice>}
      {mine && <Output job={job}><Notice kind="info">The map is ready.</Notice></Output>}
      <h2>Maps</h2>
      {maps?.length === 0 && <p className="muted">No map yet.</p>}
      {!!maps?.length && (
        <table className="data">
          <thead>
            <tr>
              <th>Target</th>
              <th>Client</th>
              <th className="num">Hosts</th>
              <th>Made</th>
              <th>
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {maps.map((map) => (
              <MapRow
                key={`${map.id} ${map.generatedAt}`}
                map={map}
                onOpen={() => void attempt(() => backend.openMap(map.id))}
                onAttach={(report) => void attempt(async () => setMaps(await backend.attachMap(map.id, report)))}
              />
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function Plugins(props: { clients: string[] } & JobProps) {
  const backend = useBackend();
  const { job, onRun, onStop } = props;
  const [plugins, setPlugins] = useState<Plugin[] | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const running = job.request?.action === "plugin" ? job.request.id : job.request?.action === "map" ? "mapping" : null;
  const [selected, setSelected] = useState<string | null>(running);
  const plugin = plugins?.find((item) => item.id === selected) ?? plugins?.[0];

  useEffect(() => {
    backend.listPlugins().then(setPlugins, (error) => setFailure(message(error)));
  }, [backend]);

  return (
    <div className="page">
      <Header
        title="Plugins"
        actions={
          <button
            className="button"
            onClick={() => backend.openPluginsFolder().catch((error) => setFailure(message(error)))}
          >
            Open plugins folder
          </button>
        }
      />
      {failure && <Notice kind="error">{failure}</Notice>}
      <div className="live">
        <ul className="host-list wide" aria-label="Plugins">
          {plugins?.map((item) => (
            <li key={item.id}>
              <button aria-current={plugin === item || undefined} onClick={() => setSelected(item.id)}>
                <strong>{item.name}</strong>
                <span className="host-meta">{item.description}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="scroll">
          {!plugins && !failure && <p className="muted">Loading…</p>}
          {plugins?.length === 0 && <p className="muted">No plugin in the plugins folder.</p>}
          {plugin?.screen === "mapping" && <Mapping clients={props.clients} job={job} onRun={onRun} onStop={onStop} />}
          {plugin?.form && <PluginForm key={plugin.id} plugin={plugin} job={job} onRun={onRun} onStop={onStop} />}
          {plugin && !plugin.screen && !plugin.form && (
            <div className="panel">
              <h2>{plugin.name}</h2>
              {plugin.error ? (
                <Notice kind="error">{plugin.error}</Notice>
              ) : (
                <Notice kind="info">
                  This plugin only runs in the CLI. To use it here, describe its form in its <code>manifest.json</code>.
                </Notice>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
