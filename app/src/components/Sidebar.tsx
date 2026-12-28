import { Activity, FolderSearch, Moon, Puzzle, Radar, Settings, Sun, Wrench } from "lucide-react";
import type { Theme } from "../App";
import { duration } from "../lib/format";
import { isActive, type ScanState, type ScanStatus } from "../lib/scanState";
import { ScanIcon } from "./ScanOutcome";

export type Screen = "new" | "scan" | "results" | "plugins" | "settings" | "tools";

const ITEMS = [
  { id: "new", label: "New scan", icon: Radar },
  { id: "results", label: "Results", icon: FolderSearch },
  { id: "plugins", label: "Plugins", icon: Puzzle },
  { id: "settings", label: "Settings", icon: Settings },
  { id: "tools", label: "Tools", icon: Wrench },
] as const;

const OUTCOME: Partial<Record<ScanStatus, string>> = {
  completed: "Done",
  cancelled: "Stopped",
  failed: "Failed",
  no_hosts: "No host",
};

export function Mark() {
  return (
    <svg className="mark" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" aria-hidden="true">
      <path d="M2.5 8V2.5H8M16 2.5h5.5V8M21.5 16v5.5H16M8 21.5H2.5V16" />
      <circle cx="12" cy="12" r="3.2" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function Sidebar(props: {
  screen: Screen;
  onNavigate: (screen: Screen) => void;
  scan: ScanState;
  /** What is missing in Tools */
  missing: number;
  theme: Theme;
  onTheme: () => void;
}) {
  const { scan } = props;
  return (
    <nav className="sidebar" aria-label="Main">
      <div className="brand">
        <Mark />
        <span>AutoRecon</span>
      </div>
      <ul>
        {ITEMS.map(({ id, label, icon: Icon }) => (
          <li key={id}>
            <button
              className="nav-item"
              aria-current={props.screen === id ? "page" : undefined}
              title={label}
              onClick={() => props.onNavigate(id)}
            >
              <Icon size={17} aria-hidden="true" />
              <span>{label}</span>
              {id === "tools" && props.missing > 0 && (
                <b className="count" aria-label={`${props.missing} missing`}>
                  {props.missing}
                </b>
              )}
            </button>
          </li>
        ))}
        {scan.status !== "idle" && (
          <li className="nav-scan">
            <button
              className={`nav-item ${scan.status}`}
              aria-current={props.screen === "scan" ? "page" : undefined}
              title={`Scan of ${scan.request?.target}${isActive(scan) ? "" : `: ${OUTCOME[scan.status]}`}`}
              onClick={() => props.onNavigate("scan")}
            >
              {isActive(scan) ? (
                <Activity size={17} aria-hidden="true" className="live" />
              ) : (
                <ScanIcon status={scan.status} size={17} />
              )}
              <span className="truncate">{scan.request?.target}</span>
              {isActive(scan) ? <time>{duration(scan.elapsed)}</time> : <b className="outcome">{OUTCOME[scan.status]}</b>}
            </button>
          </li>
        )}
      </ul>
      <button className="nav-item theme" title="Switch theme" onClick={props.onTheme}>
        {props.theme === "dark" ? <Sun size={17} aria-hidden="true" /> : <Moon size={17} aria-hidden="true" />}
        <span>{props.theme === "dark" ? "Light theme" : "Dark theme"}</span>
      </button>
    </nav>
  );
}
