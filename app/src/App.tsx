import { useEffect, useState } from "react";
import { MockupBar } from "./components/MockupBar";
import { Sidebar, type Screen } from "./components/Sidebar";
import { reports } from "./lib/mock";
import { isActive } from "./lib/scanState";
import type { Outcome } from "./lib/simulator";
import type { ScanRequest } from "./lib/types";
import { useScan } from "./lib/useScan";
import { LiveScan } from "./screens/LiveScan";
import { NewScan } from "./screens/NewScan";
import { Plugins } from "./screens/Plugins";
import { ReportView } from "./screens/Report";
import { Results } from "./screens/Results";
import { SettingsScreen } from "./screens/Settings";
import { Setup } from "./screens/Setup";
import { Tools } from "./screens/Tools";

export type EngineState = "current" | "outdated" | "missing";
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

export function App() {
  const [screen, setScreen] = useState<Screen>("new");
  const [target, setTarget] = useState<string | null>(null);
  const [draft, setDraft] = useState<Partial<ScanRequest>>({});
  const [engine, setEngine] = useState<EngineState>("current");
  const [outcome, setOutcome] = useState<Outcome>("completed");
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const { scan, start, stop } = useScan(outcome);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("theme", theme);
    } catch {
      // The choice then lasts for this session only.
    }
  }, [theme]);

  const go = (next: Screen) => {
    setTarget(null);
    setScreen(next);
  };
  const openReport = (name: string) => {
    setTarget(name);
    setScreen("results");
  };
  const scanAgain = (request: Partial<ScanRequest>) => {
    setDraft(request);
    go("new");
  };

  const report = reports.find((item) => item.target === target);

  return (
    <div className="window">
      <MockupBar engine={engine} onEngine={setEngine} outcome={outcome} onOutcome={setOutcome} />
      {engine === "missing" ? (
        <Setup onDone={() => setEngine("current")} />
      ) : (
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
                busy={isActive(scan)}
                onOpenTools={() => go("tools")}
                onOpenScan={() => go("scan")}
                onStart={(request) => {
                  start(request);
                  go("scan");
                }}
              />
            )}
            {screen === "scan" && (
              <LiveScan
                scan={scan}
                onStop={stop}
                onReport={() => openReport(reports[0].target)}
                onAgain={() => scanAgain(scan.request ?? {})}
              />
            )}
            {screen === "results" &&
              (report ? (
                <ReportView
                  report={report}
                  onBack={() => setTarget(null)}
                  onAgain={() => scanAgain({ client: report.client, target: report.target })}
                />
              ) : (
                <Results reports={reports} onOpen={openReport} onNew={() => go("new")} />
              ))}
            {screen === "plugins" && <Plugins />}
            {screen === "settings" && <SettingsScreen />}
            {screen === "tools" && (
              <Tools engine={engine} scanning={isActive(scan)} onUpdated={() => setEngine("current")} />
            )}
          </main>
        </div>
      )}
    </div>
  );
}
