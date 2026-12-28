import { useEffect, useRef, useState } from "react";
import { engineLost, idleScan, isActive, scanReducer } from "./scanState";
import { simulateScan, type Outcome } from "./simulator";
import type { ScanRequest } from "./types";

/** Step 3 of the plan replaces the simulator with the engine; the returned shape stays. */
export function useScan(outcome: Outcome) {
  const [scan, setScan] = useState(idleScan);
  const running = useRef<ReturnType<typeof simulateScan> | null>(null);

  useEffect(() => () => running.current?.dispose(), []);

  return {
    scan,
    start(request: ScanRequest) {
      running.current?.dispose();
      running.current = simulateScan(request, outcome, {
        onEvent: (event) => setScan((state) => scanReducer(state, event)),
        onTick: (at) =>
          setScan((state) => (isActive(state) ? { ...state, elapsed: Math.max(state.elapsed, at) } : state)),
        onLost: () => setScan(engineLost),
      });
    },
    stop() {
      setScan((state) => (state.status === "running" ? { ...state, status: "stopping" } : state));
      running.current?.stop();
    },
  };
}
