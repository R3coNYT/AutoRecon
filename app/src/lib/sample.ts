import type { Backend } from "./backend";
import * as mock from "./mock";
import { reports } from "./mock";
import { simulateScan } from "./simulator";
import { toHandle } from "./findings";
import type { EngineEvent, EngineStatus, FindingCounts, JobEvent, JobRequest, SavedScope, SetupStep } from "./types";

/** Stands in for the shell in a browser. */
export function createSampleBackend(): Backend {
  let send: (event: EngineEvent) => void = () => {};
  let stop = () => {};
  let sendJob: (event: JobEvent) => void = () => {};
  let jobTimer: ReturnType<typeof setInterval>;
  let { settings, tools, maps, examinations } = mock;
  let scopes: SavedScope[] = [];
  // ?engine=missing, outdated or incomplete shows the other states
  let engine = (new URLSearchParams(location.search).get("engine") ?? "current") as EngineStatus["state"];
  let stopSetup = () => {};

  const endJob = (request: JobRequest) => {
    if (request.action === "install")
      tools = tools.map((tool) => (tool.name === request.tool ? { ...tool, installed: true, version: "1.0.0" } : tool));
    if (request.action === "map") {
      const id = `${request.client}/${request.target.replace("/", "_")}`;
      const made = { id, client: request.client, target: request.target, hosts: 3, generatedAt: Date.now() };
      maps = [{ ...made, reports: [], attached: [] }, ...maps.filter((map) => map.id !== id)];
    }
    sendJob({ type: "finished", state: "completed" });
  };

  return {
    sample: true,
    engineStatus: async () => ({
      state: engine,
      version: engine === "missing" || engine === "outdated" ? null : "1.0.0",
      required: "1.0.0",
      path: "C:\\Tools\\AutoRecon",
      canScan: engine === "current",
      writable: true,
      canElevate: false,
    }),
    installEngine: async (onEvent) => {
      let stopped = false;
      stopSetup = () => (stopped = true);
      for (const name of ["engine", "python", "packages", "files"] satisfies SetupStep[]) {
        onEvent({ type: "step", name });
        for (let part = 1; part <= 5; part++) {
          if (name === "engine") onEvent({ type: "progress", percent: part * 20 });
          else onEvent({ type: "log", text: `Working on ${name}, part ${part}` });
          await new Promise((resolve) => setTimeout(resolve, 250));
          if (stopped) return false;
        }
      }
      engine = "current";
      return true;
    },
    stopEngineInstall: async () => stopSetup(),
    restartAsAdmin: async () => {},
    listResults: async () => ({ clients: [...new Set(reports.map((report) => report.client!))], reports }),
    readReport: async (id, version) => {
      const report = reports.find((one) => one.id === id) ?? reports[0];
      const scan = examinations[id]?.scans.find((one) => one.id === version);
      return scan ? { ...report, generatedAt: scan.date } : report;
    },
    examine: async (id, version) => {
      const known = examinations[id];
      return version ? { ...known, changes: null, comparable: [] } : known;
    },
    decide: async (id, { key, state, note }) => {
      const findings = examinations[id].findings.map((one) => (one.key === key ? { ...one, state, note, reopened: "" as const } : one));
      examinations = { ...examinations, [id]: { ...examinations[id], findings } };
      return examinations[id];
    },
    countFindings: async () =>
      Object.fromEntries(
        Object.entries(examinations).map(([id, known]) => {
          const counts: FindingCounts[string] = {};
          for (const { severity } of known.findings.filter(toHandle)) counts[severity] = (counts[severity] ?? 0) + 1;
          return [id, counts];
        }),
      ),
    preparePdf: async () => {},
    readFile: async (_, file) => {
      // A server of the sample mode can hold some files
      const answer = await fetch(`sample/${file}`);
      if (!answer.ok || answer.headers.get("content-type")?.includes("html")) throw new Error("Sample data has no real file.");
      return answer.arrayBuffer();
    },
    saveCopy: async () => false,
    openLink: async (url) => void window.open(url, "_blank", "noopener"),
    openItem: async () => {
      throw new Error("Sample data has no real file.");
    },
    listScopes: async () => scopes,
    saveScope: async (client, target, scope) => {
      const credentials = scope.credentials.map(({ url, login, kind }) => ({ url, login, kind }));
      return (scopes = [...scopes.filter((s) => s.client !== client || s.target !== target), { client, target, scope: { ...scope, credentials } }]);
    },
    parseScope: async () => mock.scope,
    startScan: async (request) => {
      stop = simulateScan(request, (event) => send(event));
    },
    watchScan: async (onEvent) => {
      send = onEvent;
    },
    stopScan: async () => stop(),
    startJob: async (request) => {
      let count = 0;
      sendJob({ type: "requested", request });
      jobTimer = setInterval(() => {
        count += 1;
        sendJob({ type: "log", text: request.action === "install" ? `${count * 25}%` : `Reply ${count}: time=${11 + count}ms` });
        if (count < 4) return;
        clearInterval(jobTimer);
        endJob(request);
      }, 450);
    },
    watchJob: async (onEvent) => {
      sendJob = onEvent;
    },
    stopJob: async () => {
      clearInterval(jobTimer);
      sendJob({ type: "finished", state: "cancelled" });
    },
    readSettings: async () => settings,
    saveSettings: async ({ shodanKey, openaiKey, claudeKey, ...changes }) =>
      (settings = {
        ...settings,
        ...changes,
        shodanKey: shodanKey === undefined ? settings.shodanKey : !!shodanKey,
        openaiKey: openaiKey === undefined ? settings.openaiKey : !!openaiKey,
        claudeKey: claudeKey === undefined ? settings.claudeKey : !!claudeKey,
      }),
    listModels: async (provider) => mock.models[provider],
    chooseImage: async (kind) => (settings = { ...settings, images: { ...settings.images, [kind]: mock.logoSample } }),
    listTools: async () => tools,
    listPlugins: async () => mock.plugins,
    listMaps: async () => maps,
    attachMap: async (id, report) =>
      (maps = maps.map((map) => (map.id === id ? { ...map, attached: [report] } : map))),
    openMap: async () => {
      throw new Error("Sample data has no real file.");
    },
    openPluginsFolder: async () => {
      throw new Error("Sample data has no real file.");
    },
    onCloseRequested: async () => () => {},
    quit: async () => {},
  };
}
