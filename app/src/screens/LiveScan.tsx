import { Check, LoaderCircle, Minus, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { ScanBanner } from "../components/ScanOutcome";
import { Header, Notice, RiskTag } from "../components/ui";
import { duration, plural } from "../lib/format";
import { message } from "../lib/backend";
import { NMAP_MODES } from "../lib/options";
import { canResume, isActive, type Host, type ScanState, type StepState } from "../lib/scanState";

const STEP_ICON = {
  running: <LoaderCircle size={14} className="spin" />,
  done: <Check size={14} />,
  failed: <X size={14} />,
  skipped: <Minus size={14} />,
  stopped: <Minus size={14} />,
};
const STEP_LABEL: Record<StepState, string> = {
  running: "running",
  done: "done",
  failed: "failed",
  skipped: "skipped",
  stopped: "stopped",
};

/** Axis steps that keep four to eight ticks whatever the scan length. */
function ticks(span: number): number[] {
  const step = [10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600].find((value) => span / value <= 7) ?? 7200;
  return Array.from({ length: Math.floor(span / step) + 1 }, (_, i) => i * step);
}

function Waterfall({ host, elapsed }: { host: Host; elapsed: number }) {
  const span = Math.max(60, elapsed * 1.04);
  const end = useRef<HTMLLIElement>(null);
  const count = host.steps.length;
  useEffect(() => {
    // Returns a promise in recent browsers, which must not become the cleanup of this effect
    void end.current?.scrollIntoView?.({ block: "nearest" });
  }, [count]);

  return (
    <div className="waterfall">
      <div className="axis" aria-hidden="true">
        <span />
        <div>
          {ticks(span).map((tick) => (
            <i key={tick} style={{ left: `${(tick / span) * 100}%` }}>
              {duration(tick)}
            </i>
          ))}
        </div>
        <span />
      </div>
      <ol>
        {host.steps.map((step, index) => {
          const until = step.end ?? elapsed;
          return (
            <li key={`${step.name}-${index}`} className={step.state} title={step.reason} ref={index === count - 1 ? end : undefined}>
              <span className="step-name">
                {STEP_ICON[step.state]}
                <span>{step.name}</span>
                <span className="sr-only">
                  {STEP_LABEL[step.state]}
                  {step.reason && `: ${step.reason}`}
                </span>
              </span>
              <span className="track">
                {step.state === "skipped" ? (
                  <em aria-hidden="true">{step.reason}</em>
                ) : (
                  <i
                    style={{
                      left: `${(step.start / span) * 100}%`,
                      width: `${(Math.max(0, until - step.start) / span) * 100}%`,
                    }}
                  />
                )}
              </span>
              <time>{step.state === "skipped" ? "Skipped" : duration(until - step.start)}</time>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

export function LiveScan(props: { scan: ScanState; onStop: () => void; onReport: () => void; onAgain: () => void; onResume: () => Promise<void> }) {
  const { scan } = props;
  const [selected, setSelected] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [onlyProblems, setOnlyProblems] = useState(false);
  const logRef = useRef<HTMLDivElement>(null);
  const following = useRef(true);
  const active = isActive(scan);
  const host = scan.hosts.find((item) => item.name === selected) ?? scan.hosts[0];
  const logs = onlyProblems ? scan.logs.filter((line) => line.level !== "info") : scan.logs;

  useEffect(() => {
    const box = logRef.current;
    if (box && following.current) box.scrollTop = box.scrollHeight;
  }, [logs.length]);

  const mode = NMAP_MODES.find((item) => item.value === scan.request?.nmapMode)?.label;

  return (
    <div className="page">
      <Header
        title={<span className="mono">{scan.request?.target ?? "No scan"}</span>}
        detail={
          <>
            <span>{scan.request?.client}</span>
            <span>
              {scan.ai ? "AI scan" : `Nmap ${mode}`}
              {!scan.ai && scan.request?.nmapMode === "custom" && scan.request.nmapArgs && (
                <code> {scan.request.nmapArgs}</code>
              )}
            </span>
          </>
        }
        actions={
          active ? (
            confirming && scan.status === "running" ? (
              <>
                <button className="button" autoFocus onClick={() => setConfirming(false)}>
                  Keep running
                </button>
                <button className="button danger" onClick={props.onStop}>
                  Stop now
                </button>
              </>
            ) : (
              <button className="button" disabled={scan.status === "stopping"} onClick={() => setConfirming(true)}>
                {scan.status === "stopping" ? "Stopping…" : "Stop scan"}
              </button>
            )
          ) : (
            <>
              {canResume(scan) && (
                <button
                  className="button"
                  onClick={() => {
                    setFailure(null);
                    props.onResume().catch((error) => setFailure(message(error)));
                  }}
                >
                  Finish the scan
                </button>
              )}
              <button className="button" onClick={props.onAgain}>
                Scan again
              </button>
            </>
          )
        }
      />
      {failure && <Notice kind="error">{failure}</Notice>}
      <ScanBanner scan={scan} onReport={props.onReport} />
      <div className="live">
        {scan.hosts.length > 1 && (
          <ul className="host-list" aria-label="Hosts">
            {scan.hosts.map((item) => (
              <li key={item.name}>
                <button aria-current={item.name === host?.name || undefined} onClick={() => setSelected(item.name)}>
                  <span className="mono truncate">{item.name}</span>
                  {item.result ? (
                    <span className="host-meta">
                      {item.result.risk && <RiskTag {...item.result.risk} />}
                      {plural(item.result.ports, "port")}
                    </span>
                  ) : (
                    <span className="host-meta truncate">
                      {item.error
                        ? "Failed"
                        : (item.steps.findLast((step) => step.state === "running")?.name ?? "Not finished")}
                    </span>
                  )}
                </button>
              </li>
            ))}
          </ul>
        )}
        <div className="live-main">
          {host?.error && <Notice kind="error">{host.error}</Notice>}
          {host?.result && !host.steps.length ? (
            <p className="empty">Analyzed before this scan was interrupted. Its results are kept.</p>
          ) : host ? (
            <Waterfall host={host} elapsed={scan.elapsed} />
          ) : (
            <p className="empty">{scan.ai ? "The AI runs this scan. Its commands are in the log." : !active ? "No step was run." : scan.outputDir ? "Looking for hosts…" : "Starting the engine…"}</p>
          )}
          <section className="logs" aria-label="Log">
            <div className="logs-bar">
              <h2>Log</h2>
              <label className="check">
                <input type="checkbox" checked={onlyProblems} onChange={(e) => setOnlyProblems(e.target.checked)} />
                <span>Warnings and errors only</span>
              </label>
            </div>
            <div
              className="log-lines"
              ref={logRef}
              tabIndex={0}
              onScroll={({ currentTarget: box }) => {
                following.current = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
              }}
            >
              {logs.length === 0 && <p>{onlyProblems ? "No warning or error." : "Nothing yet."}</p>}
              {logs.map((line, index) => (
                <p key={index} className={line.level}>
                  <time>{duration(line.at)}</time>
                  {line.text}
                </p>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
