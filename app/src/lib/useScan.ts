import { useEffect, useRef, useState } from "react";
import { useBackend } from "./backend";
import { idleScan, isActive, scanReducer } from "./scanState";

/** Follows the scan run by the shell, including one that started before the interface was loaded. */
export function useScan() {
  const backend = useBackend();
  const [scan, setScan] = useState(idleScan);
  /** When the scan started, on the clock of this page. Infinity while unknown. */
  const origin = useRef(Infinity);
  const active = isActive(scan);

  useEffect(() => {
    let watching = true;
    void backend.watchScan((event) => {
      if (!watching) return;
      if (event.type === "requested") origin.current = Infinity;
      if (event.type === "started") origin.current = performance.now();
      if ("at" in event) origin.current = Math.min(origin.current, performance.now() - event.at * 1000);
      setScan((state) => scanReducer(state, event));
    });
    return () => {
      watching = false;
    };
  }, [backend]);

  useEffect(() => {
    // The sample scan runs faster than real time and sends its own clock
    if (!active || backend.sample) return;
    const timer = setInterval(() => {
      const at = (performance.now() - origin.current) / 1000;
      if (at > 0) setScan((state) => scanReducer(state, { type: "clock", at }));
    }, 500);
    return () => clearInterval(timer);
  }, [active, backend]);

  return scan;
}
