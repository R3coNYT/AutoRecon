import type { AiProvider, NmapMode } from "./types";

/** Same order and names as core/ai_providers.py */
export const AI_PROVIDERS: { id: AiProvider; name: string; company: string }[] = [
  { id: "openai", name: "ChatGPT", company: "OpenAI" },
  { id: "claude", name: "Claude", company: "Anthropic" },
];

export const NMAP_MODES: { value: NmapMode; label: string; description: string }[] = [
  { value: "auto", label: "Auto", description: "Ports found by masscan, or every port if it finds none" },
  { value: "full", label: "Full", description: "All 65,535 ports. Slowest" },
  { value: "top200", label: "Top 200", description: "The 200 most common ports. Fastest" },
  { value: "custom", label: "Custom", description: "Your own Nmap arguments" },
];

export interface CheckOption {
  key: string;
  label: string;
  tool?: string;
}

/** The --no-* switches of main.py. All are on by default, as in the CLI. */
export const CHECKS: { group: string; options: CheckOption[] }[] = [
  {
    group: "Discovery",
    options: [
      { key: "theharvester", label: "Public emails and hosts", tool: "theHarvester" },
      { key: "dns", label: "DNS security" },
      { key: "takeover", label: "Subdomain takeover" },
      { key: "shodan", label: "Shodan lookup" },
      { key: "service_checks", label: "Service checks (FTP, SSH, Redis…)" },
    ],
  },
  {
    group: "Web",
    options: [
      { key: "crawl", label: "Crawl pages" },
      { key: "dir_bruteforce", label: "Hidden directories", tool: "gobuster" },
      { key: "param_discovery", label: "Hidden parameters", tool: "arjun" },
      { key: "screenshot", label: "Screenshots", tool: "gowitness" },
      { key: "cloud_buckets", label: "Cloud storage buckets" },
    ],
  },
  {
    group: "Vulnerabilities",
    options: [
      { key: "xss", label: "Reflected XSS" },
      { key: "dom_xss", label: "DOM XSS", tool: "Chromium" },
      { key: "sqli", label: "SQL injection", tool: "sqlmap" },
      { key: "jwt", label: "JWT tokens" },
      { key: "nvd", label: "CVE lookup" },
    ],
  },
];

export const defaultOptions = (): Record<string, boolean> =>
  Object.fromEntries([
    ...CHECKS.flatMap((group) => group.options.map((option) => [option.key, true])),
    ["pdf", true],
  ]);
