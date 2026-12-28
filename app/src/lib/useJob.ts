import { useEffect, useState } from "react";
import { useBackend } from "./backend";
import type { JobEvent, JobRequest } from "./types";

export interface JobState {
  status: "idle" | "running" | "stopping" | "completed" | "cancelled" | "failed";
  request: JobRequest | null;
  lines: string[];
  reason: string | null;
}

export const idleJob: JobState = { status: "idle", request: null, lines: [], reason: null };

export const jobActive = (job: JobState) => job.status === "running" || job.status === "stopping";

export function jobReducer(state: JobState, event: JobEvent): JobState {
  switch (event.type) {
    case "requested":
      return { ...idleJob, status: "running", request: event.request };
    case "stopping":
      return { ...state, status: "stopping" };
    case "log":
      return { ...state, lines: [...state.lines, event.text].slice(-2000) };
    case "finished":
      return { ...state, status: event.state, reason: event.reason ?? null };
    case "lost":
      return state.status === "stopping"
        ? { ...state, status: "cancelled" }
        : { ...state, status: "failed", reason: ["The engine stopped unexpectedly.", event.detail].filter(Boolean).join("\n") };
    default:
      return state;
  }
}

/** Follows the job run by the shell, including one that started before the interface was loaded. */
export function useJob() {
  const backend = useBackend();
  const [job, setJob] = useState(idleJob);
  useEffect(() => {
    let watching = true;
    void backend.watchJob((event) => {
      if (watching) setJob((state) => jobReducer(state, event));
    });
    return () => {
      watching = false;
    };
  }, [backend]);
  return job;
}
