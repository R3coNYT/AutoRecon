import { CircleCheck, CircleMinus, CircleSlash, CircleX, LoaderCircle, X } from "lucide-react";
import { duration, plural } from "../lib/format";
import { hasReport, isActive, type ScanState, type ScanStatus } from "../lib/scanState";
import { RiskTag } from "./ui";

const TITLE: Record<ScanStatus, string> = {
  idle: "Not started",
  running: "Scan in progress",
  stopping: "Stopping the scan",
  completed: "Scan completed",
  cancelled: "Scan stopped",
  failed: "Scan failed",
  no_hosts: "No host found",
};

export function ScanIcon({ status, size }: { status: ScanStatus; size: number }) {
  const props = { size, "aria-hidden": true } as const;
  if (status === "completed") return <CircleCheck {...props} />;
  if (status === "failed") return <CircleX {...props} />;
  if (status === "cancelled") return <CircleMinus {...props} />;
  if (status === "no_hosts") return <CircleSlash {...props} />;
  return <LoaderCircle {...props} className="spin" />;
}

/** What the engine is doing, also between two steps and once they are all done. */
function activity(scan: ScanState): string {
  if (scan.status === "stopping") return "Finished hosts are kept.";
  if (!scan.outputDir) return "Starting the engine";
  if (scan.ai) return "ChatGPT runs this scan";
  if (!scan.hosts.length) return "Looking for hosts";
  const running = new Set(
    scan.hosts.flatMap((host) => host.steps.filter((step) => step.state === "running").map((step) => step.name)),
  );
  const over = scan.hosts.filter((host) => host.result || host.error).length;
  const now = running.size
    ? [...running].slice(0, 3).join(", ")
    : over === scan.hosts.length
      ? "Writing the report"
      : "Preparing the next step";
  return scan.hosts.length > 1 ? `${now} (${over} of ${plural(scan.hosts.length, "host")} finished)` : now;
}

function Findings({ scan }: { scan: ScanState }) {
  const results = scan.hosts.flatMap((host) => host.result ?? []);
  const total = (key: "ports" | "cves") => results.reduce((sum, result) => sum + result[key], 0);
  const risk = results.flatMap((result) => result.risk ?? []).sort((a, b) => b.score - a.score)[0];
  const failed = scan.hosts.filter((host) => host.error).length;
  if (!results.length) return <>{failed ? `${plural(failed, "host")} failed.` : "The report is ready."}</>;
  return (
    <>
      {[
        results.length > 1 && plural(results.length, "host"),
        plural(total("ports"), "open port"),
        plural(total("cves"), "CVE"),
        failed > 0 && `${plural(failed, "host")} failed`,
      ]
        .filter(Boolean)
        .join(", ")}
      {risk && <RiskTag {...risk} />}
    </>
  );
}

function Detail({ scan }: { scan: ScanState }) {
  if (isActive(scan)) return <>{activity(scan)}</>;
  if (scan.status === "completed") return <Findings scan={scan} />;
  if (scan.status !== "cancelled") return <>{scan.reason}</>;
  const finished = scan.hosts.filter((host) => host.result).length;
  return (
    <>
      {finished
        ? `${plural(finished, "finished host")} kept in a partial report.`
        : "No host was finished. The raw output files are kept."}
    </>
  );
}

/** State of the scan, always at the same place on its screen: running, then how it ended. */
export function ScanBanner({ scan, onReport }: { scan: ScanState; onReport: () => void }) {
  if (scan.status === "idle") return null;
  const active = isActive(scan);
  return (
    <div className={`scan-banner ${scan.status}`} role={scan.status === "failed" ? "alert" : active ? undefined : "status"}>
      <ScanIcon status={scan.status} size={24} />
      <div>
        <strong>{active ? TITLE[scan.status] : `${TITLE[scan.status]} ${scan.status === "completed" ? "in" : "after"} ${duration(scan.elapsed)}`}</strong>
        <p>
          <Detail scan={scan} />
        </p>
      </div>
      {active && <time>{duration(scan.elapsed)}</time>}
      {hasReport(scan) && (
        <button className="button primary" onClick={onReport}>
          Open report
        </button>
      )}
    </div>
  );
}

/** Tells that the scan ended to someone who is on another screen. */
export function ScanToast(props: { scan: ScanState; onReport: () => void; onShow: () => void; onClose: () => void }) {
  const { scan } = props;
  return (
    <div className={`toast ${scan.status}`} role="status">
      <ScanIcon status={scan.status} size={20} />
      <div>
        <strong>{TITLE[scan.status]}</strong>
        <p className="mono truncate">{scan.request?.target}</p>
      </div>
      <button className="button small" onClick={hasReport(scan) ? props.onReport : props.onShow}>
        {hasReport(scan) ? "Open report" : "Show scan"}
      </button>
      <button className="close" aria-label="Dismiss" onClick={props.onClose}>
        <X size={16} aria-hidden="true" />
      </button>
    </div>
  );
}
