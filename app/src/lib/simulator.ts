import type { EngineEvent, Risk, ScanRequest } from "./types";

/** Mockup only: replays a plausible scan in place of the real engine. */
export type Outcome = "completed" | "failed" | "no_hosts";

const SPEED = 12;

const STEPS: [name: string, seconds: number, option?: string][] = [
  ["theHarvester", 24, "theharvester"],
  ["DNS audit", 6, "dns"],
  ["Takeover check", 4, "takeover"],
  ["Masscan", 41],
  ["Nmap", 96],
  ["Service checks", 9, "service_checks"],
  ["HTTPX", 5],
  ["Nuclei", 74],
  ["HTTP probe", 3],
  ["Security headers", 1],
  ["Crawling", 38, "crawl"],
  ["XSS scan", 26, "xss"],
  ["SQLi scan", 52, "sqli"],
  ["Dir bruteforce", 47, "dir_bruteforce"],
  ["Screenshots", 12, "screenshot"],
  ["CVE lookup", 18, "nvd"],
];

const RISKS: Risk[] = [
  { score: 72, level: "HIGH" },
  { score: 34, level: "MEDIUM" },
  { score: 12, level: "LOW" },
  { score: 41, level: "POTENTIAL" },
];

function hostsFor(target: string): string[] {
  if (target.includes("/")) {
    const base = target.split("/")[0].split(".").slice(0, 3).join(".");
    return [`${base}.10`, `${base}.12`, `${base}.31`];
  }
  if (/^[\d.]+$/.test(target) || target.includes(":")) return [target];
  return [target, `www.${target}`, `mail.${target}`, `api.${target}`];
}

export function buildTimeline(request: ScanRequest, outcome: Outcome): EngineEvent[] {
  const events: EngineEvent[] = [];
  if (outcome === "no_hosts") {
    return [
      { type: "log", at: 1, level: "info", text: `Host discovery on ${request.target}` },
      { type: "log", at: 14, level: "warning", text: "No alive hosts detected." },
      {
        type: "finished",
        at: 15,
        state: "no_hosts",
        reason: `No host answered on ${request.target}. Check the address and your VPN, then try again.`,
      },
    ];
  }
  let end = 0;
  hostsFor(request.target).forEach((host, index) => {
    let at = 1 + index * 3;
    for (const [name, seconds, option] of STEPS) {
      if (option && request.options[option] === false) continue;
      const failed = name === "Nuclei" && index === 2;
      const length = Math.max(1, Math.round(seconds * (1 + ((index * 7 + name.length) % 5) / 10)));
      events.push({ type: "step", at, host, name, state: "running" });
      events.push({ type: "log", at, level: "info", text: `${name} started on ${host}` });
      at += length;
      events.push({ type: "step", at, host, name, state: failed ? "failed" : "done" });
      events.push(
        failed
          ? { type: "log", at, level: "error", text: `${name} failed on ${host}: templates not found` }
          : { type: "log", at, level: "info", text: `${name} finished on ${host} in ${length}s` },
      );
    }
    events.push({ type: "host_done", at, host, ports: 4 - (index % 3), cves: (index * 5 + 7) % 9, risk: RISKS[index % 4] });
    end = Math.max(end, at);
  });
  events.push({ type: "log", at: end + 1, level: "info", text: "Writing report.json and report.pdf" });
  events.push({ type: "finished", at: end + 6, state: "completed" });
  events.sort((a, b) => ("at" in a ? a.at : 0) - ("at" in b ? b.at : 0));
  return outcome === "failed" ? events.filter((e) => "at" in e && e.at < 90) : events;
}

export function simulateScan(
  request: ScanRequest,
  outcome: Outcome,
  callbacks: { onEvent: (event: EngineEvent) => void; onTick: (at: number) => void; onLost: () => void },
): { stop: () => void; dispose: () => void } {
  const timeline = buildTimeline(request, outcome);
  const startedAt = performance.now();
  let next = 0;
  let stopping = false;
  callbacks.onEvent({ type: "started", request, outputDir: `results/${request.client}/${request.target}` });

  const now = () => ((performance.now() - startedAt) / 1000) * SPEED;
  const timer = setInterval(() => {
    if (stopping) return;
    while (next < timeline.length) {
      const event = timeline[next];
      if ("at" in event && event.at > now()) break;
      callbacks.onEvent(event);
      next += 1;
    }
    if (next < timeline.length) callbacks.onTick(now());
    else {
      clearInterval(timer);
      callbacks.onLost();
    }
  }, 100);

  return {
    stop: () => {
      stopping = true;
      clearInterval(timer);
      setTimeout(() => callbacks.onEvent({ type: "finished", at: now(), state: "cancelled" }), 900);
    },
    dispose: () => clearInterval(timer),
  };
}
