import { describe, expect, it } from "vitest";
import { idleScan, scanReducer, type ScanState } from "./scanState";
import type { EngineEvent, ScanRequest } from "./types";

const request: ScanRequest = {
  client: "acme",
  target: "acme.example",
  nmapMode: "full",
  nmapArgs: "",
  options: {},
};
const requested: EngineEvent = { type: "requested", request };
const started: EngineEvent = { type: "started", request, outputDir: "/tmp/x" };
const lost: EngineEvent = { type: "lost", detail: "ImportError: x" };
const step = (name: string, state: "running" | "done" | "failed", at: number): EngineEvent => ({
  type: "step",
  host: "a",
  name,
  state,
  at,
});
const play = (...events: EngineEvent[]): ScanState => [requested, ...events].reduce(scanReducer, idleScan);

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
    const state = play(started, step("Nmap", "running", 2), requested, started);
    expect(state.hosts).toEqual([]);
  });
});

it("keeps a stop asked while the engine was starting", () => {
  expect(play({ type: "stopping" }, started).status).toBe("stopping");
});

it("keeps why a host or a step failed", () => {
  const failed: EngineEvent = { type: "step", host: "a", name: "Nuclei", state: "failed", at: 3, reason: "timeout" };
  const state = play(started, step("Nuclei", "running", 1), failed, {
    type: "host_failed",
    host: "a",
    at: 4,
    reason: "boom",
  });
  expect(state.hosts[0]).toMatchObject({ error: "boom", result: null });
  expect(state.hosts[0].steps[0].reason).toBe("timeout");
});

it("never goes back in time", () => {
  expect(play(started, { type: "clock", at: 9 }, step("Nmap", "running", 2)).elapsed).toBe(9);
});

describe("when the engine is lost", () => {
  it("is a visible failure when the engine dies", () => {
    const state = play(started, step("Nmap", "running", 2), lost);
    expect(state.status).toBe("failed");
    expect(state.reason).toContain("ImportError: x");
    expect(state.hosts[0].steps[0].state).toBe("stopped");
  });

  it("is a cancellation when a stop was requested", () => {
    expect(play(started, { type: "stopping" }, lost).status).toBe("cancelled");
  });

  it("does not touch a finished scan", () => {
    const done = play(started, { type: "finished", at: 1, state: "completed" });
    expect(scanReducer(done, lost)).toBe(done);
  });
});

it("shows the standard steps when the AI could not run the scan", () => {
  const byAi = scanReducer(scanReducer(idleScan, requested), { type: "started", request, outputDir: "/tmp/x", ai: true });
  expect(byAi.ai).toBe(true);
  expect(scanReducer(byAi, step("Nmap", "running", 1)).ai).toBe(false);
});
