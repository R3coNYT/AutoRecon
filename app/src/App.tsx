import { useCallback, useEffect, useRef, useState } from "react";
import { CloseDialog } from "./components/CloseDialog";
import { ScanToast } from "./components/ScanOutcome";
import { Sidebar, type Screen } from "./components/Sidebar";
import { message, useBackend } from "./lib/backend";
import { isActive } from "./lib/scanState";
import type { EngineStatus, FindingCounts, Listing, ScanRequest, Settings, Tool } from "./lib/types";
import { useEngineSetup } from "./lib/useEngineSetup";
import { jobActive, useJob } from "./lib/useJob";
import { useScan } from "./lib/useScan";
import { engineProblem, Unavailable } from "./screens/Engine";
import { LiveScan } from "./screens/LiveScan";
import { NewScan } from "./screens/NewScan";
import { Plugins } from "./screens/Plugins";
import { ReportScreen } from "./screens/Report";
import { Results } from "./screens/Results";
import { SettingsScreen } from "./screens/Settings";
import { Setup } from "./screens/Setup";
import { Tools } from "./screens/Tools";

export type Theme = "dark" | "light";

function initialTheme(): Theme {
  try {
    const saved = localStorage.getItem("theme");
    if (saved === "dark" || saved === "light") return saved;
  } catch {
    // Storage can be unavailable; the system preference is enough.
  }
  return window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

/** The engine names the folder of a scan; its last two parts identify the report. */
const reportId = (outputDir: string) => outputDir.split(/[\\/]/).filter(Boolean).slice(-2).join("/");

export function App() {
  const backend = useBackend();
  const scan = useScan();
  const job = useJob();
  const setup = useEngineSetup();
  const [screen, setScreen] = useState<Screen>("new");
  const [openId, setOpenId] = useState<string | null>(null);
  const [draft, setDraft] = useState<Partial<ScanRequest>>({});
  const [engine, setEngine] = useState<EngineStatus | null>(null);
  const [listing, setListing] = useState<Listing | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [counts, setCounts] = useState<FindingCounts | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [settingsFailure, setSettingsFailure] = useState<string | null>(null);
  const [tools, setTools] = useState<Tool[] | null>(null);
  const [checking, setChecking] = useState(false);
  const [toolsFailure, setToolsFailure] = useState<string | null>(null);
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const active = isActive(scan);
  /** The scan ended while another screen was open */
  const [unseen, setUnseen] = useState(false);
  const wasActive = useRef(false);
  useEffect(() => {
    if (active !== wasActive.current) setUnseen(!active && screen !== "scan");
    wasActive.current = active;
  }, [active, screen]);

  const recount = useCallback(() => {
    backend.countFindings().then(setCounts, () => setCounts(null));
  }, [backend]);
  /** A decision changed the counts of the results. */
  const decided = useRef(false);

  const refresh = useCallback(async () => {
    try {
      const [status, results] = await Promise.all([backend.engineStatus(), backend.listResults()]);
      // Also read again because the CLI may have changed them
      if (status.canScan) {
        try {
          setSettings(await backend.readSettings());
          setSettingsFailure(null);
        } catch (error) {
          setSettings(null);
          setSettingsFailure(message(error));
        }
      }
      setEngine(status);
      setListing(results);
      setFailure(null);
      // Slower: the list does not wait for it
      if (status.canScan) recount();
    } catch (error) {
      setFailure(message(error));
    }
  }, [backend, recount]);

  // Also when a scan starts or ends, which changes the results
  useEffect(() => void refresh(), [refresh, active]);

  // After a first installation, Setup says what comes next before leaving the screen
  const installed = setup.status === "done" && engine?.state !== "missing";
  useEffect(() => {
    if (installed) void refresh();
  }, [refresh, installed]);

  // Slower than the rest, so nothing waits for it. Again after an installation, even a failed one
  const canScan = !!engine?.canScan;
  const installing = jobActive(job) && job.request?.action === "install";
  const checkTools = useCallback(async () => {
    if (!canScan) return;
    setChecking(true);
    try {
      setTools(await backend.listTools());
      setToolsFailure(null);
    } catch (error) {
      setToolsFailure(message(error));
    }
    setChecking(false);
  }, [backend, canScan]);
  useEffect(() => {
    if (!installing) void checkTools();
  }, [checkTools, installing]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("theme", theme);
    } catch {
      // The choice then lasts for this session only.
    }
  }, [theme]);

  const go = (next: Screen) => {
    if (decided.current) recount();
    decided.current = false;
    setOpenId(null);
    setScreen(next);
    if (next === "scan") setUnseen(false);
    if (next !== "scan") void refresh();
  };
  const openReport = (id: string) => {
    setOpenId(id);
    setScreen("results");
  };
  const openScanReport = () => {
    setUnseen(false);
    openReport(reportId(scan.outputDir));
  };
  const resume = async (client: string, target: string) => {
    // The engine takes everything else from the report
    await backend.startScan({ client, target, nmapMode: "auto", nmapArgs: "", options: {}, resume: true });
    go("scan");
  };
  const scanAgain = (request: Partial<ScanRequest>) => {
    setDraft(request);
    go("new");
  };

  if (!engine || !listing)
    return (
      <main className="empty loading">
        {failure ? (
          <>
            <p role="alert">{failure}</p>
            <button className="button" onClick={() => void refresh()}>
              Try again
            </button>
          </>
        ) : (
          <p>Loading…</p>
        )}
      </main>
    );

  const missing = (tools ?? []).filter((tool) => !tool.installed && (!tool.aiOnly || settings?.ai));
  const unavailable = (title: string) => (
    <Unavailable
      title={title}
      action={
        engine.canScan ? (
          <button className="button" onClick={() => void refresh()}>
            Try again
          </button>
        ) : (
          <button className="button" onClick={() => go("tools")}>
            Show engine
          </button>
        )
      }
    >
      {engineProblem(engine) ?? settingsFailure}
    </Unavailable>
  );

  if (engine.state === "missing") return <Setup engine={engine} setup={setup} onCheck={refresh} onDone={() => go("tools")} />;

  return (
    <div className="shell">
      <Sidebar
        screen={screen}
        onNavigate={go}
        scan={scan}
        missing={engine.canScan ? missing.length : 1}
        theme={theme}
        onTheme={() => setTheme(theme === "dark" ? "light" : "dark")}
      />
      <main className="main">
        {screen === "new" && (
          <NewScan
            key={`${draft.client}/${draft.target}`}
            draft={draft}
            busy={active}
            engine={engine}
            listing={listing}
            settings={settings}
            tools={tools}
            onOpenSettings={() => go("settings")}
            onOpenTools={() => go("tools")}
            onOpenScan={() => go("scan")}
            onStart={async (request) => {
              await backend.startScan(request);
              go("scan");
            }}
          />
        )}
        {screen === "scan" && (
          <LiveScan
            scan={scan}
            onStop={() => void backend.stopScan()}
            onReport={openScanReport}
            onAgain={() => scanAgain(scan.request ?? {})}
            onResume={() => resume(scan.request?.client ?? "", scan.request?.target ?? "")}
          />
        )}
        {screen === "results" &&
          (openId ? (
            <ReportScreen
              key={openId}
              id={openId}
              onBack={() => go("results")}
              onDecided={() => (decided.current = true)}
              onAgain={(report) => scanAgain({ client: report.client ?? undefined, target: report.target })}
              onResume={(report) => resume(report.client ?? "", report.target)}
            />
          ) : (
            <Results reports={listing.reports} failure={failure} counts={counts} onOpen={openReport} onNew={() => go("new")} />
          ))}
        {screen === "plugins" &&
          (engine.canScan ? (
            <Plugins
              clients={listing.clients}
              job={job}
              onRun={(request) => backend.startJob(request)}
              onStop={() => void backend.stopJob()}
            />
          ) : (
            unavailable("Plugins")
          ))}
        {screen === "settings" &&
          (settings ? <SettingsScreen settings={settings} onSaved={setSettings} /> : unavailable("Settings"))}
        {screen === "tools" && (
          <Tools
            engine={engine}
            setup={setup}
            tools={tools}
            checking={checking}
            failure={toolsFailure}
            job={job}
            onCheck={() => {
              void refresh();
              void checkTools();
            }}
            onInstall={(tool) => {
              setToolsFailure(null);
              backend.startJob({ action: "install", tool }).catch((error) => setToolsFailure(message(error)));
            }}
            onStop={() => void backend.stopJob()}
          />
        )}
      </main>
      {unseen && (
        <ScanToast scan={scan} onReport={openScanReport} onShow={() => go("scan")} onClose={() => setUnseen(false)} />
      )}
      <CloseDialog scanning={active} />
    </div>
  );
}
