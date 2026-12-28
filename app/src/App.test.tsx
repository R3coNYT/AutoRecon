import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { App } from "./App";
import { Crash } from "./components/Crash";
import { BackendContext, type Backend } from "./lib/backend";
import { ReportView } from "./screens/Report";
import type { EngineEvent, EngineStatus, Listing, Report } from "./lib/types";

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

it("opens on the host most at risk", () => {
  show({ a: {}, b: { risk: { score: 80, level: "HIGH" } }, c: { risk: { score: 10, level: "LOW" } } });
  expect(screen.getByRole("button", { current: true }).textContent).toContain("b");
});

it("shows why a port scan failed instead of claiming there are no ports", () => {
  show({ a: { nmap_structured: { open_ports: [], error: "Nmap scan timed out." } } });
  expect(screen.getByRole("alert").textContent).toBe("Nmap scan timed out.");
  expect(screen.queryByText("No open port was found.")).toBeNull();
});


const current: EngineStatus = { state: "current", version: "1.0.0", required: "1.0.0", path: "/opt/autorecon", canScan: true };

async function openApp(options: { engine?: Partial<EngineStatus>; listing?: Listing; backend?: Partial<Backend> } = {}) {
  let send: (event: EngineEvent) => void = () => {};
  let close = () => {};
  const backend = {
    sample: false,
    engineStatus: vi.fn(async () => ({ ...current, ...options.engine })),
    listResults: vi.fn(async () => options.listing ?? { clients: ["acme"], reports: [] }),
    readReport: vi.fn(async () => report({})),
    openItem: vi.fn(async () => {}),
    startScan: vi.fn(async () => {}),
    watchScan: vi.fn(async (onEvent: typeof send) => void (send = onEvent)),
    stopScan: vi.fn(async () => {}),
    onCloseRequested: vi.fn(async (callback: () => void) => ((close = callback), () => {})),
    quit: vi.fn(async () => {}),
    ...options.backend,
  } satisfies Backend;
  await act(async () => void render(<BackendContext value={backend}><App /></BackendContext>));
  return {
    backend,
    emit: (...events: EngineEvent[]) => act(async () => events.forEach((event) => send(event))),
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
  expect(screen.getByText("Running")).toBeTruthy();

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

it("does not pretend to install a missing engine", async () => {
  const { backend } = await openApp({ engine: { state: "missing", version: null, canScan: false } });
  expect(screen.getByRole("heading").textContent).toMatch(/not installed/);
  await click("Check again");
  expect(backend.engineStatus).toHaveBeenCalledTimes(2);
});

it("shows no sample data in the real app", async () => {
  await openApp();
  for (const name of ["Plugins", "Settings", "Tools"]) {
    await click(name);
    expect(document.querySelector("main")!.textContent).toMatch(/yet/);
    expect(document.querySelector("main")!.textContent).not.toMatch(/acme|whois/);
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
