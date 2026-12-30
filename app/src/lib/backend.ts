import { Channel, invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { createContext, useContext } from "react";
import type {
  AiModel,
  AiProvider,
  Decision,
  EngineEvent,
  EngineStatus,
  Examination,
  FindingCounts,
  ImageKind,
  JobEvent,
  JobRequest,
  Listing,
  NetworkMap,
  Plugin,
  Report,
  SavedScope,
  ScanRequest,
  Scope,
  Settings,
  SettingsChanges,
  SetupEvent,
  Tool,
} from "./types";

export interface DecisionRequest {
  key: string;
  state: Decision;
  note: string;
  /** The scans on the screen, for the answer */
  version?: string;
  against?: string;
}

/** Everything the interface may ask of the computer. Rejections are messages for the user. */
export interface Backend {
  /** Invented data, for working on the interface in a browser. */
  sample: boolean;
  engineStatus(): Promise<EngineStatus>;
  /** Installs, repairs or updates the engine. False if the user stopped it. Rejects with a SetupFailure. */
  installEngine(onEvent: (event: SetupEvent) => void): Promise<boolean>;
  stopEngineInstall(): Promise<void>;
  /** Windows only. The app closes, then opens again with more rights. */
  restartAsAdmin(): Promise<void>;
  listResults(): Promise<Listing>;
  /** The last scan of a target, or a previous one. */
  readReport(id: string, version?: string): Promise<Report>;
  /** The findings with the decisions, the advice, and what changed since another scan (by default the one before). */
  examine(id: string, version?: string, against?: string): Promise<Examination>;
  /** Keeps a decision for every scan of the target. */
  decide(id: string, decision: DecisionRequest): Promise<Examination>;
  /** Findings that need attention, by scan. */
  countFindings(): Promise<FindingCounts>;
  /** Makes report.pdf, or brings it up to date with the decisions. */
  preparePdf(id: string): Promise<void>;
  /** The content of a file of a scan. */
  readFile(id: string, file: string, version?: string): Promise<ArrayBuffer>;
  /** False if the user cancels. */
  saveCopy(id: string, file: string, version?: string): Promise<boolean>;
  /** Opens a web address in the browser. */
  openLink(url: string): Promise<void>;
  /** Opens the folder of a scan, or one of its files. */
  openItem(id: string, file?: string): Promise<void>;
  /** Every saved scope, without the passwords. */
  listScopes(): Promise<SavedScope[]>;
  /** An empty scope removes the saved one. */
  saveScope(client: string, target: string, scope: Scope): Promise<SavedScope[]>;
  /** Reads a brief written by people. */
  parseScope(text: string): Promise<Scope>;
  startScan(request: ScanRequest): Promise<void>;
  /** Replays the events of the current or last scan, then sends the next ones. */
  watchScan(onEvent: (event: EngineEvent) => void): Promise<void>;
  stopScan(): Promise<void>;
  /** Runs a plugin, makes a map or installs a tool. One at a time, also during a scan. */
  startJob(request: JobRequest): Promise<void>;
  watchJob(onEvent: (event: JobEvent) => void): Promise<void>;
  stopJob(): Promise<void>;
  readSettings(): Promise<Settings>;
  saveSettings(changes: SettingsChanges): Promise<Settings>;
  /** The models that the saved key can use, or the usual ones without a key. */
  listModels(provider: AiProvider): Promise<AiModel[]>;
  /** Asks for an image file. Null if the user cancels. */
  chooseImage(kind: ImageKind): Promise<Settings | null>;
  listTools(): Promise<Tool[]>;
  listPlugins(): Promise<Plugin[]>;
  listMaps(): Promise<NetworkMap[]>;
  /** Adds a map to a PDF report of the same client. */
  attachMap(map: string, report: string): Promise<NetworkMap[]>;
  /** Opens the page of a map in the browser. */
  openMap(id: string): Promise<void>;
  openPluginsFolder(): Promise<void>;
  /** The user tried to close the window while something is running. Returns what stops listening. */
  onCloseRequested(callback: () => void): Promise<() => void>;
  /** Stops what is running, then closes the app. */
  quit(): Promise<void>;
}

export const tauriBackend: Backend = {
  sample: false,
  engineStatus: () => invoke("engine_status"),
  installEngine: (onEvent) => invoke("install_engine", { channel: new Channel<SetupEvent>(onEvent) }),
  stopEngineInstall: () => invoke("stop_engine_install"),
  restartAsAdmin: () => invoke("restart_as_admin"),
  listResults: () => invoke("list_results"),
  readReport: (id, version) => invoke("read_report", { id, version }),
  examine: (id, version, against) => invoke("examine", { id, version, against }),
  decide: (id, decision) => invoke("decide", { id, decision }),
  countFindings: () => invoke("count_findings"),
  preparePdf: (id) => invoke("prepare_pdf", { id }),
  readFile: (id, file, version) => invoke("read_file", { id, file, version }),
  saveCopy: (id, file, version) => invoke("save_copy", { id, file, version }),
  openLink: (url) => invoke("open_link", { url }),
  openItem: (id, file) => invoke("open_item", { id, file: file ?? null }),
  listScopes: () => invoke("list_scopes"),
  saveScope: (client, target, scope) => invoke("save_scope", { client, target, scope }),
  parseScope: (text) => invoke("parse_scope", { text }),
  startScan: (request) => invoke("start_scan", { request }),
  watchScan: (onEvent) => invoke("watch_scan", { channel: new Channel<EngineEvent>(onEvent) }),
  stopScan: () => invoke("stop_scan"),
  startJob: (request) => invoke("start_job", { request }),
  watchJob: (onEvent) => invoke("watch_job", { channel: new Channel<JobEvent>(onEvent) }),
  stopJob: () => invoke("stop_job"),
  readSettings: () => invoke("read_settings"),
  saveSettings: (changes) => invoke("save_settings", { changes }),
  listModels: (provider) => invoke("list_models", { provider }),
  chooseImage: (kind) => invoke("choose_image", { kind }),
  listTools: () => invoke("list_tools"),
  listPlugins: () => invoke("list_plugins"),
  listMaps: () => invoke("list_maps"),
  attachMap: (map, report) => invoke("attach_map", { map, report }),
  openMap: (id) => invoke("open_map", { id }),
  openPluginsFolder: () => invoke("open_plugins_folder"),
  onCloseRequested: (callback) => listen("close-requested", callback),
  quit: () => invoke("quit"),
};

export const BackendContext = createContext<Backend>(tauriBackend);
export const useBackend = () => useContext(BackendContext);

/** Commands reject with a plain string, or with an object that has a message. */
export const message = (error: unknown) =>
  typeof error === "object" && error && "message" in error ? String(error.message) : String(error);
