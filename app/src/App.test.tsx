import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { App } from "./App";
import { Crash } from "./components/Crash";
import { BackendContext, type Backend } from "./lib/backend";
import { ReportView } from "./screens/Report";
import * as mock from "./lib/mock";
import { createSampleBackend } from "./lib/sample";
import type { EngineEvent, EngineStatus, JobEvent, Listing, Report, SavedScope, Scope, SetupEvent, Tool } from "./lib/types";

afterEach(cleanup);

const report = (hosts: Report["hosts"]): Report => ({
  id: "c/t.example",
  client: "c",
  target: "t.example",
  generatedAt: "2026-01-01T00:00:00",
  hosts,
  files: [],
});
const show = (hosts: Report["hosts"]) =>
  render(<ReportView report={report(hosts)} onBack={() => {}} onAgain={() => {}} />);

it("shows markup coming from a target as plain text", () => {
  const { container } = show({ "t.example": { httpx: [{ url: "http://t.example", title: "<img src=x><b>Hi</b>" }] } });
  fireEvent.click(screen.getByRole("tab", { name: /Web/ }));
  expect(screen.getByText("<img src=x><b>Hi</b>")).toBeTruthy();
  expect(container.querySelector("img, td b")).toBeNull();
});

it.each([
  ["no host", {}],
  ["an empty host", { a: {} }],
  ["null fields", { a: { risk: null, nmap_structured: null, httpx: null, cves: null, tls: null, cms: null } }],
])("opens every tab of a report with %s", (_, hosts) => {
  show(hosts as Report["hosts"]);
  for (const name of [/Vulnerabilities/, /Web/, /Files/, /Overview/]) fireEvent.click(screen.getByRole("tab", { name }));
  expect(screen.getByText("No open port was found.")).toBeTruthy();
});

it("lists every page found, filters them, and opens a screenshot", async () => {
  const pages = Array.from({ length: 250 }, (_, i) => ({ url: `http://t.example/p${i}`, status: i === 99 ? 404 : 200 }));
  const shot = { url: "http://t.example/", screenshot_path: "screenshots/a.jpeg" };
  const openItem = vi.fn(async () => {});
  render(
    <BackendContext value={{ openItem } as unknown as Backend}>
      <ReportView report={report({ a: { pages, screenshots: [shot] } })} onBack={() => {}} onAgain={() => {}} />
    </BackendContext>,
  );
  fireEvent.click(screen.getByRole("tab", { name: /^Web ?250$/ }));
  expect(screen.queryByText("http://t.example/p99")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Show all 250 pages" }));
  expect(screen.getByText("http://t.example/p99")).toBeTruthy();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "404" } });
  expect(screen.getAllByText(/^http:\/\/t\.example\/p/).map((cell) => cell.textContent)).toEqual(["http://t.example/p99"]);
  fireEvent.click(screen.getByRole("button", { name: "Open image" }));
  expect(openItem).toHaveBeenCalledWith("c/t.example", "screenshots/a.jpeg");
});

it("says which checks did not run", () => {
  show({ a: { checks: [{ name: "Nuclei", state: "skipped", reason: "nuclei is not installed" }, { name: "Nmap", state: "done" }] } });
  expect(screen.getByText("nuclei is not installed")).toBeTruthy();
  expect(screen.queryByText("Nmap")).toBeNull();
});

it("opens on the host most at risk", () => {
  show({ a: {}, b: { risk: { score: 80, level: "HIGH" } }, c: { risk: { score: 10, level: "LOW" } } });
  expect(screen.getByRole("button", { current: true }).textContent).toContain("b");
});

it("shows why a port scan failed instead of claiming there are no ports", () => {
  show({ a: { nmap_structured: { open_ports: [], error: "Nmap scan timed out." } } });
  expect(screen.getByRole("alert").textContent).toBe("Nmap scan timed out.");
  expect(screen.queryByText("No open port was found.")).toBeNull();
});


const current: EngineStatus = { state: "current", version: "1.0.0", required: "1.0.0", path: "/opt/autorecon", canScan: true, writable: true, canElevate: false };

const installed = (name: string): Tool => ({
  name, usedFor: "", required: name === "Nmap", aiOnly: false, installed: true, version: "1.0", source: null, manual: null,
});
const absent = (name: string, source: string | null = "from github.com"): Tool => ({
  ...installed(name), installed: false, version: null, source, manual: source ? null : "See its page",
});

async function openApp(options: { engine?: Partial<EngineStatus>; listing?: Listing; backend?: Partial<Backend> } = {}) {
  let send: (event: EngineEvent) => void = () => {};
  let sendJob: (event: JobEvent) => void = () => {};
  let close = () => {};
  const backend = {
    sample: false,
    engineStatus: vi.fn(async () => ({ ...current, ...options.engine })),
    installEngine: vi.fn(async () => true),
    stopEngineInstall: vi.fn(async () => {}),
    restartAsAdmin: vi.fn(async () => {}),
    listResults: vi.fn(async () => options.listing ?? { clients: ["acme"], reports: [] }),
    readReport: vi.fn(async () => report({})),
    openItem: vi.fn(async () => {}),
    listScopes: vi.fn(async () => [] as SavedScope[]),
    saveScope: vi.fn(async (client: string, target: string, scope: Scope) => [{ client, target, scope }]),
    parseScope: vi.fn(async () => mock.scope),
    startScan: vi.fn(async () => {}),
    watchScan: vi.fn(async (onEvent: typeof send) => void (send = onEvent)),
    stopScan: vi.fn(async () => {}),
    startJob: vi.fn(async () => {}),
    watchJob: vi.fn(async (onEvent: typeof sendJob) => void (sendJob = onEvent)),
    stopJob: vi.fn(async () => {}),
    readSettings: vi.fn(async () => ({ ...mock.settings, name: "" })),
    saveSettings: vi.fn(async () => mock.settings),
    listModels: vi.fn(async (provider: "openai" | "claude") => mock.models[provider]),
    chooseImage: vi.fn(async () => null),
    listTools: vi.fn(async () => [installed("Nmap"), installed("masscan"), installed("httpx"), installed("nuclei")]),
    listPlugins: vi.fn(async () => mock.plugins),
    listMaps: vi.fn(async () => [] as typeof mock.maps),
    attachMap: vi.fn(async () => mock.maps),
    openMap: vi.fn(async () => {}),
    openPluginsFolder: vi.fn(async () => {}),
    onCloseRequested: vi.fn(async (callback: () => void) => ((close = callback), () => {})),
    quit: vi.fn(async () => {}),
    ...options.backend,
  } satisfies Backend;
  await act(async () => void render(<BackendContext value={backend}><App /></BackendContext>));
  return {
    backend,
    emit: (...events: EngineEvent[]) => act(async () => events.forEach((event) => send(event))),
    emitJob: (...events: JobEvent[]) => act(async () => events.forEach((event) => sendJob(event))),
    requestClose: () => act(async () => close()),
  };
}
const click = (name: string | RegExp) => act(async () => void fireEvent.click(screen.getByRole("button", { name })));
const request = { client: "acme", target: "10.0.0.0/24", nmapMode: "auto" as const, nmapArgs: "", options: {} };
const started: EngineEvent[] = [
  { type: "requested", request },
  { type: "started", request, outputDir: "C:\\Tools\\AutoRecon\\results\\acme\\10.0.0.0_24" },
];

it("refuses an invalid target, then runs a scan up to its report", async () => {
  const { backend, emit } = await openApp();
  await click("Start scan");
  expect(screen.getByRole("alert").textContent).toMatch(/Enter an IP/);
  expect(backend.startScan).not.toHaveBeenCalled();

  fireEvent.change(screen.getByLabelText("Target"), { target: { value: "10.0.0.0/24" } });
  await click("Start scan");
  expect(backend.startScan).toHaveBeenCalledWith(expect.objectContaining({ client: "acme", target: "10.0.0.0/24" }));
  await emit(...started);
  expect(screen.getByText("Scan in progress")).toBeTruthy();

  await click("Stop scan");
  await click("Stop now");
  expect(backend.stopScan).toHaveBeenCalled();
  await emit({ type: "stopping" });
  expect(screen.getByRole("button", { name: "Stopping…" })).toBeTruthy();

  await emit(
    { type: "host_done", at: 4, host: "10.0.0.1", ports: 1, cves: 0, risk: null },
    { type: "finished", at: 5, state: "cancelled" },
  );
  await click("Open report");
  expect(backend.readReport).toHaveBeenCalledWith("acme/10.0.0.0_24");
});

const oneHost = (state: "completed" | "failed", reason?: string): EngineEvent[] => [
  { type: "step", at: 1, host: "10.0.0.1", name: "Nmap", state: "running" },
  { type: "step", at: 9, host: "10.0.0.1", name: "Nmap", state: "done" },
  { type: "host_done", at: 9, host: "10.0.0.1", ports: 2, cves: 1, risk: { score: 72, level: "HIGH" } },
  { type: "finished", at: 65, state, reason },
];

it("says what the scan is doing, even once every step is done, then that it is over", async () => {
  const { emit } = await openApp();
  await emit(...started);
  await click(/10\.0\.0\.0\/24/);
  const [running, done, host, finished] = oneHost("completed");
  await emit(running);
  const banner = () => screen.getByText(/^Scan (in progress|completed)/).closest(".scan-banner")!.textContent;
  expect(banner()).toContain("Nmap");
  await emit(done, host);
  expect(banner()).toContain("Writing the report");
  await emit(finished);
  expect(banner()).toContain("Scan completed in 1:05");
  expect(banner()).toContain("2 open ports, 1 CVE");
  expect(banner()).toContain("High 72");
  expect(screen.getByRole("button", { name: /10\.0\.0\.0\/24/ }).textContent).toContain("Done");
  expect(screen.queryByRole("button", { name: "Dismiss" })).toBeNull();
});

it("tells that the scan is over on another screen, and leads to the report", async () => {
  const { backend, emit } = await openApp();
  await emit(...started);
  await click("Settings");
  await emit(...oneHost("completed"));
  expect(screen.getByRole("status").textContent).toContain("Scan completed");
  await click("Open report");
  expect(backend.readReport).toHaveBeenCalledWith("acme/10.0.0.0_24");
  expect(screen.queryByRole("button", { name: "Dismiss" })).toBeNull();
});

it("shows why a scan failed", async () => {
  const { emit } = await openApp();
  await emit(...started);
  await emit({ type: "finished", at: 5, state: "failed", reason: "Nmap is missing." });
  await click("Show scan");
  expect(screen.getByRole("alert").textContent).toContain("Nmap is missing.");
  expect(screen.queryByRole("button", { name: "Open report" })).toBeNull();
});

it("says why a scan could not start", async () => {
  await openApp({ backend: { startScan: () => Promise.reject("A scan is already running.") } });
  fireEvent.change(screen.getByLabelText("Target"), { target: { value: "10.0.0.5" } });
  await click("Start scan");
  expect(screen.getByRole("alert").textContent).toBe("A scan is already running.");
  expect(screen.getByRole("button", { name: "Start scan" }).hasAttribute("disabled")).toBe(false);
});

it("finds a running scan again after a reload", async () => {
  const { emit } = await openApp();
  await emit(...started, { type: "clock", at: 65 });
  expect(screen.getByRole("button", { name: /10\.0\.0\.0\/24/ }).textContent).toContain("1:05");
});

it("reads results but does not scan with an outdated engine", async () => {
  const listing = { clients: ["c"], reports: [report({ a: {} }), { ...report({}), id: "c/bad", target: "bad.example", error: "damaged" }] };
  const { backend } = await openApp({ engine: { state: "outdated", version: null, canScan: false }, listing });
  expect(screen.getByRole("button", { name: "Start scan" }).hasAttribute("disabled")).toBe(true);
  expect(screen.getByText(/needs version 1\.0\.0 to scan/)).toBeTruthy();
  await click("Results");
  expect(screen.getByText("Unreadable")).toBeTruthy();
  await click("t.example");
  expect(backend.readReport).toHaveBeenCalledWith("c/t.example");
});

/** An installation that the test drives. */
function engineInstall() {
  let status: Partial<EngineStatus> = {};
  let send: (event: SetupEvent) => void = () => {};
  let end: { resolve: (done: boolean) => void; reject: (reason: unknown) => void };
  const installEngine = vi.fn((onEvent: typeof send) => {
    send = onEvent;
    return new Promise<boolean>((resolve, reject) => (end = { resolve, reject }));
  });
  return {
    backend: { installEngine, engineStatus: vi.fn(async () => ({ ...current, ...status })) },
    become: (next: Partial<EngineStatus>) => (status = next),
    emit: (...events: SetupEvent[]) => act(async () => events.forEach((event) => send(event))),
    finish: (done: boolean) => act(async () => end.resolve(done)),
    fail: (reason: unknown) => act(async () => end.reject(reason)),
  };
}
const missing = { state: "missing", version: null, canScan: false } as const;

it("installs a missing engine, then leads to the tools", async () => {
  const install = engineInstall();
  install.become(missing);
  await openApp({ backend: install.backend });
  await click("Check again");
  expect(install.backend.engineStatus).toHaveBeenCalledTimes(2);
  expect(install.backend.installEngine).not.toHaveBeenCalled();
  await click("Install engine");
  await install.emit({ type: "step", name: "engine" }, { type: "progress", percent: 40 });
  expect(screen.getByText("Download the engine (40%)")).toBeTruthy();
  await install.emit({ type: "step", name: "packages" }, { type: "log", text: "Collecting rich" });
  expect(screen.getByRole("status").textContent).toBe("Collecting rich");
  install.become({});
  await install.finish(true);
  expect(screen.getByRole("heading").textContent).toBe("The engine is ready");
  await click("Continue");
  expect(screen.getByRole("heading", { name: "Tools" })).toBeTruthy();
});

it("can stop the installation of the engine", async () => {
  const install = engineInstall();
  install.become(missing);
  const { backend } = await openApp({ backend: install.backend });
  await click("Install engine");
  await click("Stop");
  expect(backend.stopEngineInstall).toHaveBeenCalled();
  expect(screen.getByRole("button", { name: "Stopping…" })).toBeTruthy();
  await install.finish(false);
  expect(screen.getByRole("button", { name: "Install engine" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("offers administrator rights only when they would help", async () => {
  const install = engineInstall();
  install.become({ ...missing, canElevate: true });
  const { backend } = await openApp({ backend: install.backend });
  await click("Install engine");
  await install.fail({ message: "The download failed.", needsAdmin: false });
  expect(screen.getByRole("alert").textContent).toBe("The download failed.");
  expect(screen.queryByRole("button", { name: /administrator/ })).toBeNull();
  await click("Try again");
  await install.fail({ message: "Your account cannot write there.", needsAdmin: true });
  await click("Restart as administrator");
  expect(backend.restartAsAdmin).toHaveBeenCalled();
});

it("updates an outdated engine from Tools, even while another screen is open", async () => {
  const install = engineInstall();
  install.become({ state: "outdated", version: "0.9.0", canScan: false });
  const { backend } = await openApp({ backend: install.backend });
  await click("Show engine");
  await click("Update engine");
  await install.emit({ type: "step", name: "files" });
  await click("Results");
  await click(/^Tools/);
  expect(screen.getByRole("button", { name: "Stop" })).toBeTruthy();
  install.become({});
  await install.finish(true);
  expect(screen.getByText("Up to date")).toBeTruthy();
  expect(backend.listTools).toHaveBeenCalled();
});

it("repairs without downloading the engine again, and says when the folder is protected", async () => {
  const install = engineInstall();
  install.become({ state: "incomplete", canScan: false });
  await openApp({ backend: install.backend });
  await click("Show engine");
  await click("Repair engine");
  expect(screen.getByText("Prepare Python")).toBeTruthy();
  expect(screen.queryByText("Download the engine")).toBeNull();
  install.become({ writable: false, canElevate: true });
  await install.finish(true);
  expect(screen.getByText(/cannot write in this folder/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Restart as administrator" })).toBeTruthy();
});

it("shows no sample data in the real app", async () => {
  await openApp();
  for (const name of ["Plugins", "Settings", "Tools"]) {
    await click(name);
    expect(document.querySelector("main")!.textContent).not.toMatch(/203\.0\.113|Example Security|Sample/);
  }
});

it("opens files and shows why one could not be opened", async () => {
  const opened = { ...report({}), files: [{ name: "report.pdf", size: 2048 }, { name: "nmap/a.txt", size: 5 }] };
  const listing = { clients: ["c"], reports: [report({})] };
  const openItem = vi.fn((_: string, file?: string) => (file === "nmap/a.txt" ? Promise.reject("Gone") : Promise.resolve()));
  await openApp({ listing, backend: { readReport: async () => opened, openItem } });
  await click("Results");
  await click("t.example");
  await click("Open PDF");
  await click("Open folder");
  expect(openItem.mock.calls).toEqual([["c/t.example", "report.pdf"], ["c/t.example", undefined]]);
  await click(/nmap\/a\.txt/);
  expect(screen.getByRole("alert").textContent).toBe("Gone");
});

it("shows the logo and the signature of the reports", async () => {
  const picture = "data:image/png;base64,AAAA";
  const settings = { ...mock.settings, images: { logo: picture, sign: true } };
  await openApp({ backend: { readSettings: async () => settings } });
  await click("Settings");
  expect(screen.getByAltText("Current logo").getAttribute("src")).toBe(picture);
  expect(screen.getByText("Added, but it cannot be shown")).toBeTruthy();
});

it("asks before closing during a scan", async () => {
  HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) {
    this.open = true;
  };
  const { backend, emit, requestClose } = await openApp();
  await emit(...started);
  await requestClose();
  expect(backend.quit).not.toHaveBeenCalled();
  await click("Stop and close");
  expect(backend.quit).toHaveBeenCalled();
});

it("survives browsers where scrolling returns a promise", async () => {
  Element.prototype.scrollIntoView = (() => Promise.resolve()) as never;
  const { emit } = await openApp();
  await emit(...started);
  await click(/10\.0\.0\.0\/24/);
  for (const name of ["Masscan", "Nmap", "Nuclei"])
    await emit({ type: "step", at: 1, host: "10.0.0.1", name, state: "running" });
  expect(screen.getByText("Nuclei", { selector: ".step-name span" })).toBeTruthy();
});

it("offers to reload when the interface breaks", () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const Broken = () => {
    throw new Error("boom");
  };
  render(<Crash><Broken /></Crash>);
  expect(screen.getByRole("button", { name: "Reload" })).toBeTruthy();
  vi.restoreAllMocks();
});

const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });

it("saves only what changed, and never shows a saved key", async () => {
  const saved = { ...mock.settings, shodanKey: true };
  const saveSettings = vi.fn(async () => ({ ...saved, nmapMode: "full" as const }));
  const { backend } = await openApp({ backend: { readSettings: async () => saved, saveSettings } });
  await click("Settings");
  expect(screen.getByRole("button", { name: "Save settings" }).hasAttribute("disabled")).toBe(true);
  expect(screen.getByLabelText<HTMLInputElement>("API key").value).toBe("");
  fireEvent.click(screen.getByLabelText(/^Full/));
  type("API key", "new-key");
  await click("Save settings");
  expect(backend.saveSettings).toHaveBeenCalledWith({ nmapMode: "full", shodanKey: "new-key" });
  expect(screen.getByLabelText<HTMLInputElement>("API key").value).toBe("");
  await click("Remove");
  await click("Save settings");
  expect(backend.saveSettings).toHaveBeenLastCalledWith({ shodanKey: "" });
  await click("New scan");
});

it("keeps what was typed when settings cannot be saved", async () => {
  await openApp({ backend: { saveSettings: () => Promise.reject("Disk full") } });
  await click("Settings");
  type("Name", "ACME");
  await click("Save settings");
  expect(screen.getByRole("alert").textContent).toBe("Disk full");
  expect(screen.getByLabelText<HTMLInputElement>("Name").value).toBe("ACME");
});

it("turns the AI scan on only once its risk was accepted", async () => {
  const { backend } = await openApp();
  await click("Settings");
  fireEvent.click(screen.getByLabelText(/Let an AI/));
  expect(screen.getByRole("button", { name: "Save settings" }).hasAttribute("disabled")).toBe(true);
  await click("I understand, turn on");
  await click("Save settings");
  expect(backend.saveSettings).toHaveBeenCalledWith({ ai: true });
});

it("starts from the port scan of the settings", async () => {
  const readSettings = async () => ({ ...mock.settings, nmapMode: "custom" as const, nmapArgs: "-sV" });
  const { backend } = await openApp({ backend: { readSettings } });
  type("Target", "10.0.0.5");
  await click("Start scan");
  expect(backend.startScan).toHaveBeenCalledWith(expect.objectContaining({ nmapMode: "custom", nmapArgs: "-sV" }));
});

it("keeps a key and a model for each AI, and uses one of them", async () => {
  const saved = { ...mock.settings, ai: true, openaiKey: true };
  const saveSettings = vi.fn(async () => ({ ...saved, aiProvider: "claude" as const, claudeKey: true }));
  const listModels = vi.fn(async (provider: "openai" | "claude") => {
    if (provider === "openai") throw "OpenAI refuses this API key.";
    return mock.models.claude;
  });
  const { backend } = await openApp({ backend: { readSettings: async () => saved, saveSettings, listModels } });
  await click("Settings");
  expect(screen.getByRole<HTMLInputElement>("radio", { name: /^ChatGPT/ }).checked).toBe(true);
  expect(screen.getByText(/cannot be read. OpenAI refuses this API key/)).toBeTruthy();
  expect(screen.getByLabelText(/^OpenAI API key/)).toBeTruthy();

  fireEvent.click(screen.getByRole("radio", { name: /^Claude/ }));
  expect(screen.getByText(/Needs a key/)).toBeTruthy();
  type("Anthropic API key", "new-key");
  expect(screen.getByText(/Results are sent to Anthropic/)).toBeTruthy();
  fireEvent.click(within(screen.getByRole("group", { name: "Claude" })).getByRole("combobox"));
  fireEvent.click(screen.getByRole("option", { name: "Claude Sonnet 5.6" }));
  listModels.mockClear();
  await click("Save settings");
  expect(backend.saveSettings).toHaveBeenCalledWith({
    aiProvider: "claude",
    claudeKey: "new-key",
    claudeModel: "claude-sonnet-5-6",
  });
  expect(listModels).toHaveBeenCalledWith("claude");
});

it.each([
  [{ openaiKey: true }, /ChatGPT will run/, true],
  [{ claudeKey: true }, /no OpenAI key/, false],
  [{ aiProvider: "claude" as const, claudeKey: true }, /Claude will run/, true],
  [{ aiProvider: "claude" as const, openaiKey: true }, /no Anthropic key/, false],
])("announces the AI scan (%o)", async (settings, text, byAi) => {
  await openApp({ backend: { readSettings: async () => ({ ...mock.settings, ai: true, ...settings }) } });
  expect(screen.getByText(text)).toBeTruthy();
  expect(screen.queryByText("Crawl pages") === null).toBe(byAi);
});

it("announces the steps skipped for lack of a tool", async () => {
  const listTools = async () => [installed("Nmap"), absent("nuclei"), absent("gobuster")];
  await openApp({ backend: { listTools } });
  const bar = () => document.querySelector(".action-bar")!.textContent;
  expect(bar()).toContain("2 steps will be skipped: nuclei, gobuster not installed.");
  fireEvent.click(screen.getByLabelText(/Hidden directories/));
  expect(bar()).toContain("1 step will be skipped: nuclei not installed.");
  expect(screen.getByLabelText("2 missing")).toBeTruthy();
});

it("does not scan without Nmap", async () => {
  await openApp({ backend: { listTools: async () => [absent("Nmap")] } });
  expect(screen.getByText(/Nmap is not installed/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Start scan" }).hasAttribute("disabled")).toBe(true);
});

it("installs a tool on request, then checks again", async () => {
  const listTools = vi.fn(async () => [installed("Nmap"), absent("httpx"), absent("gobuster"), absent("theHarvester", null)]);
  const { backend, emitJob } = await openApp({ backend: { listTools } });
  await click(/^Tools/);
  expect(screen.queryByRole("button", { name: "Install theHarvester" })).toBeNull();
  await click("Install httpx");
  const job = { action: "install" as const, tool: "httpx" };
  expect(backend.startJob).toHaveBeenCalledWith(job);
  await emitJob({ type: "requested", request: job }, { type: "log", text: "40%" });
  expect(screen.getByRole("status").textContent).toContain("40%");
  expect(screen.getByRole("button", { name: "Install gobuster" }).hasAttribute("disabled")).toBe(true);
  await emitJob({ type: "finished", state: "failed", reason: "The download failed" });
  expect(screen.getByRole("alert").textContent).toBe("The download failed");
  expect(listTools).toHaveBeenCalledTimes(2);
});

it("runs a plugin with live output and stops it", async () => {
  const { backend, emitJob } = await openApp();
  await click("Plugins");
  await click(/^Ping/);
  type("Host", "bad host");
  expect(screen.getByRole("alert")).toBeTruthy();
  type("Host", " example.com ");
  await click("Ping");
  const job = { action: "plugin" as const, id: "ping", values: { target: "example.com" } };
  expect(backend.startJob).toHaveBeenCalledWith(job);
  await emitJob({ type: "requested", request: job }, { type: "log", text: "<b>Reply</b>" });
  expect(screen.getByLabelText("Output").textContent).toBe("<b>Reply</b>");
  await click("Stop");
  expect(backend.stopJob).toHaveBeenCalled();
  await emitJob({ type: "stopping" }, { type: "lost", detail: "" });
  expect(screen.getByText("Stopped.")).toBeTruthy();
});

it("shows plugins that only run in the CLI, and broken ones", async () => {
  const broken = { ...mock.plugins[2], id: "broken", name: "Broken", error: "Bad manifest" };
  await openApp({ backend: { listPlugins: async () => [...mock.plugins, broken] } });
  await click("Plugins");
  await click(/whois/);
  expect(screen.getByText(/only runs in the CLI/)).toBeTruthy();
  await click(/Broken/);
  expect(screen.getByRole("alert").textContent).toBe("Bad manifest");
});

it("warns before replacing a map, and adds maps to reports", async () => {
  let maps = mock.maps;
  const attachMap = vi.fn(async (id: string, report: string) =>
    (maps = maps.map((map) => (map.id === id ? { ...map, attached: [report] } : map))));
  const listMaps = async () => mock.maps;
  const { backend } = await openApp({ backend: { listMaps, attachMap } });
  await click("Plugins");
  type("Target", "10.0.0.0/24");
  expect(screen.getByRole("button", { name: "Start mapping" })).toBeTruthy();
  type("Target", "203.0.113.0/24");
  expect(screen.getByText(/will be erased/)).toBeTruthy();
  await click("Replace map");
  expect(backend.startJob).toHaveBeenCalledWith({ action: "map", client: "acme", target: "203.0.113.0/24", replace: true });

  // Same target: straight to its report. Otherwise the user picks one
  await act(async () => void fireEvent.click(screen.getAllByRole("button", { name: "Add to report PDF" })[0]));
  expect(attachMap).toHaveBeenCalledWith("acme/203.0.113.0_24", "203.0.113.0_24");
  await click("Add to report PDF");
  expect(attachMap).toHaveBeenCalledTimes(1);
  await click("Add to this report");
  expect(attachMap).toHaveBeenLastCalledWith("internal-lab/192.168.56.0_24", "192.168.56.20");
  expect(screen.getAllByRole("button", { name: "Added to report" })).toHaveLength(2);
});

it("uses neither plugins nor settings with an outdated engine", async () => {
  const { backend } = await openApp({ engine: { state: "outdated", version: null, canScan: false } });
  for (const name of ["Plugins", "Settings"]) {
    await click(name);
    expect(screen.getByText(/needs version 1\.0\.0/)).toBeTruthy();
  }
  for (const call of [backend.readSettings, backend.listTools, backend.listPlugins]) expect(call).not.toHaveBeenCalled();
});

it("fills in the scope from a brief, saves it for the target, then edits it", async () => {
  const { backend } = await openApp();
  await click("Add a scope");
  await click("Paste a brief");
  type("Brief", "Targets ...");
  await click("Fill in the form");
  expect(screen.getByLabelText<HTMLTextAreaElement>("Targets").value).toContain("https://acme.example/shop");
  expect(screen.getByLabelText<HTMLInputElement>(/No load testing/).checked).toBe(true);
  type("Out of scope", "status.acme.example\n\n status.acme.example ");
  await click("Save scope");
  expect(backend.saveScope).toHaveBeenCalledWith("acme", "acme.example", { ...mock.scope, outOfScope: ["status.acme.example"] });
  expect(screen.getByLabelText<HTMLInputElement>("Target").value).toBe("acme.example");
  expect(screen.getByText(/3 targets, 1 account/)).toBeTruthy();
  expect(screen.getByLabelText<HTMLInputElement>(/Hidden directories/).disabled).toBe(true);
  await click("Edit scope");
  await click("Remove account 1");
  await click("Save scope");
  expect(backend.saveScope).toHaveBeenLastCalledWith("acme", "acme.example", expect.objectContaining({ credentials: [] }));
});

it("keeps the scope entered before the target, and saves it when the scan starts", async () => {
  const { backend } = await openApp();
  await click("Add a scope");
  type("Out of scope", "status.acme.example");
  await click("Save scope");
  expect(backend.saveScope).not.toHaveBeenCalled();
  type("Target", "acme.example");
  await click("Start scan");
  expect(backend.saveScope).toHaveBeenCalledWith("acme", "acme.example", expect.objectContaining({ outOfScope: ["status.acme.example"] }));
  expect(backend.startScan).toHaveBeenCalled();
});

it("does not start a scan whose scope could not be saved", async () => {
  const { backend } = await openApp({ backend: { saveScope: () => Promise.reject("Disk full") } });
  await click("Add a scope");
  type("Out of scope", "status.acme.example");
  await click("Save scope");
  type("Target", "acme.example");
  await click("Start scan");
  expect(screen.getByRole("alert").textContent).toBe("Disk full");
  expect(backend.startScan).not.toHaveBeenCalled();
});

it("lets the AI run on a scoped target, keeping to the scope", async () => {
  const listScopes = async () => [{ client: "acme", target: "acme.example", scope: mock.scope }];
  await openApp({ backend: { listScopes, readSettings: async () => ({ ...mock.settings, ai: true, openaiKey: true }) } });
  expect(screen.getByText(/ChatGPT will run/)).toBeTruthy();
  type("Target", "acme.example");
  expect(screen.getByText(/keep to the scope.*passwords are sent to OpenAI/)).toBeTruthy();
  expect(screen.queryByText("Crawl pages")).toBeNull();
});

it("shows the scope of a report", () => {
  render(<BackendContext value={createSampleBackend()}><ReportView report={mock.reports[0]} onBack={() => {}} onAgain={() => {}} /></BackendContext>);
  fireEvent.click(screen.getByRole("tab", { name: "Scope" }));
  expect(screen.getByText("Signed in")).toBeTruthy();
  expect(screen.getByText("Load tests")).toBeTruthy();
});
