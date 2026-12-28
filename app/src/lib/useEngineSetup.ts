import { useState } from "react";
import { message, useBackend } from "./backend";
import type { SetupEvent, SetupFailure, SetupStep } from "./types";

export interface EngineSetup {
  status: "idle" | "running" | "stopping" | "done" | "failed";
  step: SetupStep | null;
  /** Of the current download */
  percent: number | null;
  line: string;
  failure: SetupFailure | null;
  start: () => Promise<void>;
  stop: () => void;
}

const idle = { status: "idle", step: null, percent: null, line: "", failure: null } as const;
type State = Omit<EngineSetup, "start" | "stop">;

function reducer(state: State, event: SetupEvent): State {
  switch (event.type) {
    case "step":
      return { ...state, step: event.name, percent: null, line: "" };
    case "progress":
      return { ...state, percent: event.percent };
    case "log":
      return { ...state, percent: null, line: event.text };
  }
}

/** Installs, repairs or updates the engine. Kept by the app, so that changing screen loses nothing. */
export function useEngineSetup(): EngineSetup {
  const backend = useBackend();
  const [state, setState] = useState<State>(idle);
  return {
    ...state,
    start: async () => {
      setState({ ...idle, status: "running" });
      try {
        const done = await backend.installEngine((event) => setState((now) => reducer(now, event)));
        setState(done ? { ...idle, status: "done" } : idle);
      } catch (error) {
        const needsAdmin = !!(error as Partial<SetupFailure> | null)?.needsAdmin;
        setState((now) => ({ ...now, status: "failed", failure: { message: message(error), needsAdmin } }));
      }
    },
    stop: () => {
      setState((now) => ({ ...now, status: "stopping" }));
      void backend.stopEngineInstall();
    },
  };
}
