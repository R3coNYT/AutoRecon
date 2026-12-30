import type { EngineEvent, LogLevel, Risk, ScanRequest } from "./types";

export type StepState = "running" | "done" | "failed" | "skipped" | "stopped";

export interface Step {
  name: string;
  state: StepState;
  start: number;
  end: number | null;
  reason?: string;
}

export interface Host {
  name: string;
  steps: Step[];
  result: { ports: number; cves: number; risk: Risk | null } | null;
  error: string | null;
}

export interface LogLine {
  at: number;
  level: LogLevel;
  text: string;
}

export type ScanStatus =
  | "idle"
  | "running"
  | "stopping"
  | "completed"
  | "cancelled"
  | "failed"
  | "no_hosts";

export interface ScanState {
  status: ScanStatus;
  request: ScanRequest | null;
  outputDir: string;
  /** An AI runs this scan, without the standard steps */
  ai: boolean;
  hosts: Host[];
  logs: LogLine[];
  reason: string | null;
  elapsed: number;
}

export const idleScan: ScanState = {
  status: "idle",
  request: null,
  outputDir: "",
  ai: false,
  hosts: [],
  logs: [],
  reason: null,
  elapsed: 0,
};

const MAX_LOGS = 5000;

export const isActive = (state: ScanState) =>
  state.status === "running" || state.status === "stopping";

/** A scan that ended with something to read, even partial. */
export const hasReport = (state: ScanState) =>
  state.status !== "idle" &&
  !isActive(state) &&
  (state.status === "completed" || state.hosts.some((host) => host.result));

/** A scan that was interrupted once some hosts were finished: the others can still be analysed. */
export const canResume = (state: ScanState) =>
  (state.status === "cancelled" || state.status === "failed") && !state.ai && state.hosts.some((host) => host.result);

/** Once a scan is over, nothing may still look like it is running. */
function settle(hosts: Host[], at: number): Host[] {
  return hosts.map((host) => ({
    ...host,
    steps: host.steps.map((step) =>
      step.state === "running" ? { ...step, state: "stopped" as const, end: at } : step,
    ),
  }));
}

function updateHost(hosts: Host[], name: string, update: (host: Host) => Host): Host[] {
  const known = hosts.some((host) => host.name === name);
  const all = known ? hosts : [...hosts, { name, steps: [], result: null, error: null }];
  return all.map((host) => (host.name === name ? update(host) : host));
}

export function scanReducer(state: ScanState, event: EngineEvent): ScanState {
  if (event.type === "requested") return { ...idleScan, status: "running", request: event.request };
  if (!isActive(state)) return state;
  if (event.type === "started") return { ...state, request: event.request, outputDir: event.outputDir, ai: !!event.ai };
  if (event.type === "stopping") return { ...state, status: "stopping" };
  if (event.type === "lost") return engineLost(state, event.detail);

  const elapsed = Math.max(state.elapsed, event.at);
  switch (event.type) {
    case "clock":
      return { ...state, elapsed };
    case "step":
      return {
        ...state,
        // The engine runs the standard steps when the AI could not
        ai: false,
        elapsed,
        hosts: updateHost(state.hosts, event.host, (host) => {
          if (event.state === "running") {
            const step: Step = { name: event.name, state: "running", start: event.at, end: null };
            return { ...host, steps: [...host.steps, step] };
          }
          const index = host.steps.findLastIndex(
            (step) => step.name === event.name && step.state === "running",
          );
          return {
            ...host,
            steps: host.steps.map((step, i) =>
              i === index ? { ...step, state: event.state, end: event.at, reason: event.reason } : step,
            ),
          };
        }),
      };
    case "log":
      return {
        ...state,
        elapsed,
        logs: [...state.logs, { at: event.at, level: event.level, text: event.text }].slice(-MAX_LOGS),
      };
    case "host_done":
      return {
        ...state,
        elapsed,
        hosts: updateHost(state.hosts, event.host, (host) => ({
          ...host,
          result: { ports: event.ports, cves: event.cves, risk: event.risk },
        })),
      };
    case "host_failed":
      return {
        ...state,
        elapsed,
        hosts: updateHost(state.hosts, event.host, (host) => ({ ...host, error: event.reason })),
      };
    case "finished":
      return {
        ...state,
        elapsed,
        status: event.state,
        reason: event.reason ?? null,
        hosts: settle(state.hosts, elapsed),
      };
  }
}

/** The engine process ended without sending `finished`. */
function engineLost(state: ScanState, detail: string): ScanState {
  const stopping = state.status === "stopping";
  return {
    ...state,
    status: stopping ? "cancelled" : "failed",
    reason: stopping ? null : ["The engine stopped unexpectedly.", detail].filter(Boolean).join("\n"),
    hosts: settle(state.hosts, state.elapsed),
  };
}
