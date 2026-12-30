import type { Decision, Finding, Severity } from "./types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const DECISIONS: { id: Exclude<Decision, "">; label: string; hint: string }[] = [
  { id: "confirmed", label: "Confirmed", hint: "The problem is real." },
  { id: "false_positive", label: "False positive", hint: "The scan was wrong." },
  { id: "accepted", label: "Accepted risk", hint: "It is real, but it stays as it is." },
];

export const decisionLabel = (state: Decision) => DECISIONS.find((decision) => decision.id === state)?.label;

/** Someone decided that it needs no work. */
export const setAside = (finding: Finding) => finding.state === "false_positive" || finding.state === "accepted";

/** Not a simple information, and not set aside. Same rule as to_handle in core/review.py. */
export const toHandle = (finding: Finding) => finding.severity !== "info" && !setAside(finding);
