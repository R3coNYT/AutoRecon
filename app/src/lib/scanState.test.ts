import { describe, expect, it } from "vitest";
import { engineLost, idleScan, scanReducer, type ScanState } from "./scanState";
import type { EngineEvent, ScanRequest } from "./types";

const request: ScanRequest = {
  client: "acme",
  target: "acme.example",
  nmapMode: "full",
  nmapArgs: "",
  options: {},
};
const started: EngineEvent = { type: "started", request, outputDir: "/tmp/x" };
const step = (name: string, state: "running" | "done" | "failed", at: number): EngineEvent => ({
  type: "step",
  host: "a",
  name,
  state,
  at,
});
const play = (...events: EngineEvent[]): ScanState => events.reduce(scanReducer, idleScan);

describe("scanReducer", () => {
  it("tracks when each step starts and ends", () => {
    const state = play(started, step("Nmap", "running", 2), step("Nmap", "done", 9));
    expect(state.hosts[0].steps).toEqual([{ name: "Nmap", state: "done", start: 2, end: 9 }]);
    expect(state.elapsed).toBe(9);
  });

  it("closes the latest run when a step name repeats", () => {
    const state = play(
      started,
      step("Dir", "running", 1),
      step("Dir", "failed", 2),
      step("Dir", "running", 3),
      step("Dir", "done", 4),
    );
    expect(state.hosts[0].steps.map((s) => s.state)).toEqual(["failed", "done"]);
  });

  it("shows a cancelled scan as cancelled with no step left running", () => {
    const state = play(started, step("Nmap", "running", 2), {
      type: "finished",
      at: 5,
      state: "cancelled",
    });
    expect(state.status).toBe("cancelled");
    expect(state.hosts[0].steps[0]).toMatchObject({ state: "stopped", end: 5 });
  });

  it("keeps the reason when no host answers", () => {
    const state = play(started, { type: "finished", at: 1, state: "no_hosts", reason: "none" });
    expect([state.status, state.reason]).toEqual(["no_hosts", "none"]);
  });

  it("ignores late events once finished", () => {
    const done = play(started, { type: "finished", at: 1, state: "completed" });
    expect(scanReducer(done, step("Nmap", "running", 2))).toBe(done);
  });

  it("starts clean after a previous scan", () => {
    const state = play(started, step("Nmap", "running", 2), started);
    expect(state.hosts).toEqual([]);
  });
});

describe("engineLost", () => {
  it("is a visible failure when the engine dies", () => {
    const state = engineLost(play(started, step("Nmap", "running", 2)));
    expect(state.status).toBe("failed");
    expect(state.reason).toBeTruthy();
    expect(state.hosts[0].steps[0].state).toBe("stopped");
  });

  it("is a cancellation when a stop was requested", () => {
    expect(engineLost({ ...play(started), status: "stopping" }).status).toBe("cancelled");
  });

  it("does not touch a finished scan", () => {
    const done = play(started, { type: "finished", at: 1, state: "completed" });
    expect(engineLost(done)).toBe(done);
  });
});
