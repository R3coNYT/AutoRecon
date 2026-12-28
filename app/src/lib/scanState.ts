import type { EngineEvent, LogLevel, Risk, ScanRequest } from "./types";

export type StepState = "running" | "done" | "failed" | "stopped";

export interface Step {
  name: string;
  state: StepState;
  start: number;
  end: number | null;
}

export interface Host {
  name: string;
  steps: Step[];
  result: { ports: number; cves: number; risk: Risk } | null;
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
  hosts: Host[];
  logs: LogLine[];
  reason: string | null;
  elapsed: number;
}

export const idleScan: ScanState = {
  status: "idle",
  request: null,
  outputDir: "",
  hosts: [],
  logs: [],
  reason: null,
  elapsed: 0,
};

const MAX_LOGS = 5000;

export const isActive = (state: ScanState) =>
  state.status === "running" || state.status === "stopping";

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
  const all = known ? hosts : [...hosts, { name, steps: [], result: null }];
  return all.map((host) => (host.name === name ? update(host) : host));
}

export function scanReducer(state: ScanState, event: EngineEvent): ScanState {
  if (event.type === "started") {
    return {
      ...idleScan,
      status: "running",
      request: event.request,
      outputDir: event.outputDir,
    };
  }
  if (!isActive(state)) return state;

  const elapsed = Math.max(state.elapsed, event.at);
  switch (event.type) {
    case "step":
      return {
        ...state,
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
              i === index ? { ...step, state: event.state, end: event.at } : step,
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
export function engineLost(state: ScanState): ScanState {
  if (!isActive(state)) return state;
  const stopping = state.status === "stopping";
  return {
    ...state,
    status: stopping ? "cancelled" : "failed",
    reason: stopping ? null : "The engine stopped unexpectedly. The last log lines show where.",
    hosts: settle(state.hosts, state.elapsed),
  };
}
