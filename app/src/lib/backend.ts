import { Channel, invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { createContext, useContext } from "react";
import type { EngineEvent, EngineStatus, Listing, Report, ScanRequest } from "./types";

/** Everything the interface may ask of the computer. Rejections are messages for the user. */
export interface Backend {
  /** Invented data, for working on the interface in a browser. */
  sample: boolean;
  engineStatus(): Promise<EngineStatus>;
  listResults(): Promise<Listing>;
  readReport(id: string): Promise<Report>;
  /** Opens the folder of a scan, or one of its files. */
  openItem(id: string, file?: string): Promise<void>;
  startScan(request: ScanRequest): Promise<void>;
  /** Replays the events of the current or last scan, then sends the next ones. */
  watchScan(onEvent: (event: EngineEvent) => void): Promise<void>;
  stopScan(): Promise<void>;
  /** The user tried to close the window during a scan. Returns what stops listening. */
  onCloseRequested(callback: () => void): Promise<() => void>;
  /** Stops the scan, then closes the app. */
  quit(): Promise<void>;
}

export const tauriBackend: Backend = {
  sample: false,
  engineStatus: () => invoke("engine_status"),
  listResults: () => invoke("list_results"),
  readReport: (id) => invoke("read_report", { id }),
  openItem: (id, file) => invoke("open_item", { id, file: file ?? null }),
  startScan: (request) => invoke("start_scan", { request }),
  watchScan: (onEvent) => invoke("watch_scan", { channel: new Channel<EngineEvent>(onEvent) }),
  stopScan: () => invoke("stop_scan"),
  onCloseRequested: (callback) => listen("close-requested", callback),
  quit: () => invoke("quit"),
};

export const BackendContext = createContext<Backend>(tauriBackend);
export const useBackend = () => useContext(BackendContext);

/** Commands reject with a plain string. */
export const message = (error: unknown) => (error instanceof Error ? error.message : String(error));
