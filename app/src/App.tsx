import { useCallback, useEffect, useState } from "react";
import { CloseDialog } from "./components/CloseDialog";
import { Sidebar, type Screen } from "./components/Sidebar";
import { message, useBackend } from "./lib/backend";
import { isActive } from "./lib/scanState";
import type { EngineStatus, Listing, ScanRequest } from "./lib/types";
import { useScan } from "./lib/useScan";
import { EngineScreen, Pending } from "./screens/Engine";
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
  const [screen, setScreen] = useState<Screen>("new");
  const [openId, setOpenId] = useState<string | null>(null);
  const [draft, setDraft] = useState<Partial<ScanRequest>>({});
  const [engine, setEngine] = useState<EngineStatus | null>(null);
  const [listing, setListing] = useState<Listing | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const active = isActive(scan);

  const refresh = useCallback(async () => {
    try {
      const [status, results] = await Promise.all([backend.engineStatus(), backend.listResults()]);
      setEngine(status);
      setListing(results);
      setFailure(null);
    } catch (error) {
      setFailure(message(error));
    }
  }, [backend]);

  // Also when a scan starts or ends, which changes the results
  useEffect(() => void refresh(), [refresh, active]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("theme", theme);
    } catch {
      // The choice then lasts for this session only.
    }
  }, [theme]);

  const go = (next: Screen) => {
    setOpenId(null);
    setScreen(next);
    if (next === "results" || next === "new") void refresh();
  };
  const openReport = (id: string) => {
    setOpenId(id);
    setScreen("results");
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

  if (engine.state === "missing") return <Setup engine={engine} onCheck={refresh} />;

  return (
    <div className="shell">
      <Sidebar
        screen={screen}
        onNavigate={go}
        scan={scan}
        engine={engine}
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
            onReport={() => openReport(reportId(scan.outputDir))}
            onAgain={() => scanAgain(scan.request ?? {})}
          />
        )}
        {screen === "results" &&
          (openId ? (
            <ReportScreen
              key={openId}
              id={openId}
              onBack={() => go("results")}
              onAgain={(report) => scanAgain({ client: report.client ?? undefined, target: report.target })}
            />
          ) : (
            <Results reports={listing.reports} failure={failure} onOpen={openReport} onNew={() => go("new")} />
          ))}
        {screen === "plugins" &&
          (backend.sample ? (
            <Plugins />
          ) : (
            <Pending title="Plugins">Plugins cannot be run from the app yet. They still work from the CLI.</Pending>
          ))}
        {screen === "settings" &&
          (backend.sample ? (
            <SettingsScreen />
          ) : (
            <Pending title="Settings">
              Settings cannot be changed from the app yet. Scans use those of the CLI, in <code>.env</code> in the
              engine folder.
            </Pending>
          ))}
        {screen === "tools" &&
          (backend.sample ? <Tools engine={engine} /> : <EngineScreen engine={engine} onCheck={refresh} />)}
      </main>
      <CloseDialog />
    </div>
  );
}
