import type { Backend } from "./backend";
import { reports } from "./mock";
import { simulateScan } from "./simulator";
import type { EngineEvent } from "./types";

/** Stands in for the shell in a browser. */
export function createSampleBackend(): Backend {
  let send: (event: EngineEvent) => void = () => {};
  let stop = () => {};
  return {
    sample: true,
    engineStatus: async () => ({
      state: "current",
      version: "1.0.0",
      required: "1.0.0",
      path: "C:\\Tools\\AutoRecon",
      canScan: true,
    }),
    listResults: async () => ({ clients: [...new Set(reports.map((report) => report.client!))], reports }),
    readReport: async (id) => reports.find((report) => report.id === id) ?? reports[0],
    openItem: async () => {
      throw new Error("Sample data has no real file.");
    },
    startScan: async (request) => {
      stop = simulateScan(request, (event) => send(event));
    },
    watchScan: async (onEvent) => {
      send = onEvent;
    },
    stopScan: async () => stop(),
    onCloseRequested: async () => () => {},
    quit: async () => {},
  };
}
