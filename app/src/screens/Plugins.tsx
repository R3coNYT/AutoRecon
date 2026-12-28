import { useEffect, useState } from "react";
import { Select } from "../components/Select";
import { Field, Header, Notice } from "../components/ui";
import { date } from "../lib/format";
import { reports } from "../lib/mock";
import { validateTarget } from "../lib/validate";

const PLUGINS = [
  { id: "mapping", name: "Mapping", description: "Hosts, services and network topology" },
  { id: "ping", name: "Ping", description: "Check that a host answers" },
  { id: "custom", name: "whois-lookup", description: "Added by you" },
] as const;

function Ping() {
  const [target, setTarget] = useState("");
  const [lines, setLines] = useState<string[]>([]);
  const [running, setRunning] = useState(false);
  const error = target ? validateTarget(target) : null;

  useEffect(() => {
    if (!running) return;
    if (lines.length === 4) {
      setRunning(false);
      return;
    }
    const timer = setTimeout(
      () => setLines([...lines, `Reply from ${target.trim()}: time=${11 + lines.length}ms TTL=57`]),
      450,
    );
    return () => clearTimeout(timer);
  }, [running, lines, target]);

  return (
    <form
      className="panel"
      onSubmit={(event) => {
        event.preventDefault();
        if (validateTarget(target)) return;
        setLines([]);
        setRunning(true);
      }}
    >
      <h2>Ping</h2>
      <div className="inline-form">
        <Field label="Host" htmlFor="ping-target" error={error}>
          <input
            id="ping-target"
            className="mono"
            value={target}
            placeholder="example.com"
            spellCheck={false}
            onChange={(e) => setTarget(e.target.value)}
          />
        </Field>
        <button className="button primary" disabled={running || !target || !!error}>
          {running ? "Pinging…" : "Ping"}
        </button>
      </div>
      {(running || lines.length > 0) && (
        <pre className="output" aria-live="polite">
          {lines.join("\n")}
          {!running && "\n\n4 sent, 4 received, 0% loss"}
        </pre>
      )}
    </form>
  );
}

const maps = [
  { client: "acme", target: "203.0.113.0/24", date: "2026-12-18T10:30:00", hosts: 14 },
  { client: "internal-lab", target: "192.168.56.0/24", date: "2026-11-27T09:40:00", hosts: 5 },
];

const clients = [...new Set(reports.map((report) => report.client!))].map((name) => ({ value: name, label: name }));

function Mapping() {
  const [client, setClient] = useState(clients[0].value);
  const [target, setTarget] = useState("");
  const [attached, setAttached] = useState<string | null>(null);
  const existing = maps.find((map) => map.target === target.trim());
  const error = target ? validateTarget(target) : null;
  return (
    <div className="panel">
      <h2>Map a network</h2>
      <form className="inline-form" onSubmit={(event) => event.preventDefault()}>
        <Field label="Client" htmlFor="map-client">
          <Select id="map-client" value={client} options={clients} onChange={setClient} />
        </Field>
        <Field label="Target" htmlFor="map-target" error={error}>
          <input
            id="map-target"
            className="mono"
            value={target}
            placeholder="192.168.1.0/24"
            spellCheck={false}
            onChange={(e) => setTarget(e.target.value)}
          />
        </Field>
        <button className="button primary" disabled={!target || !!error}>
          {existing ? "Replace map" : "Start mapping"}
        </button>
      </form>
      {existing && <Notice kind="warning">The map made on {date(existing.date)} will be erased.</Notice>}
      <h2>Maps</h2>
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
            <tr key={map.target}>
              <td className="mono">{map.target}</td>
              <td>{map.client}</td>
              <td className="num">{map.hosts}</td>
              <td>{date(map.date)}</td>
              <td className="row-actions">
                <button className="button small">Open map</button>
                <button
                  className="button small"
                  disabled={attached === map.target}
                  onClick={() => setAttached(map.target)}
                >
                  {attached === map.target ? "Added to report" : "Add to report PDF"}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Plugins() {
  const [selected, setSelected] = useState<string>("mapping");
  return (
    <div className="page">
      <Header title="Plugins" actions={<button className="button">Open plugins folder</button>} />
      <div className="live">
        <ul className="host-list wide" aria-label="Plugins">
          {PLUGINS.map((plugin) => (
            <li key={plugin.id}>
              <button aria-current={selected === plugin.id || undefined} onClick={() => setSelected(plugin.id)}>
                <strong>{plugin.name}</strong>
                <span className="host-meta">{plugin.description}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="scroll">
          {selected === "mapping" && <Mapping />}
          {selected === "ping" && <Ping />}
          {selected === "custom" && (
            <div className="panel">
              <h2>whois-lookup</h2>
              <Notice kind="info">
                This plugin only runs in the CLI. To use it here, describe its form in its <code>manifest.json</code>.
              </Notice>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
