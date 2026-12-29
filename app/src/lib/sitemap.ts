import type { HostReport } from "./types";

export interface Address {
  url: string;
  /** Undefined when the scan knows the address without having asked for it */
  status?: number;
  /** Title of the page, type of the file or destination of the redirect */
  about: string;
  found: string[];
}

/** Every web address of a host, once, whichever step found it. Same rules as site_map in core/findings.py. */
export function siteMap(host: HostReport): Address[] {
  const known = new Map<string, Address>();
  const add = (url: string | undefined | null, found: string, status?: number | null, about?: string | null) => {
    let key;
    try {
      const parsed = new URL(url ?? "");
      parsed.hash = "";
      key = parsed.href;
    } catch {
      return;
    }
    const entry = known.get(key) ?? { url: key, about: "", found: [] };
    known.set(key, entry);
    if (!entry.found.includes(found)) entry.found.push(found);
    entry.status ??= status ?? undefined;
    entry.about ||= about ?? "";
  };
  const to = (url?: string | null) => (url ? `Redirects to ${url}` : "");

  for (const page of [...(host.pages ?? []), ...(host.web_files ?? [])]) {
    add(page.url, page.found ?? "link", page.status, page.title || to(page.redirects_to) || page.type);
    if (page.login) add(page.url, "account");
  }
  for (const page of host.httpx ?? []) add(page.url, "start", page.status_code, page.title);
  for (const hit of host.dir_bruteforce ?? []) add(hit.url, "directory search", hit.status, to(hit.redirect));
  for (const url of host.robots_sitemap?.sitemap_urls ?? []) add(url, "sitemap");
  for (const url of host.robots_sitemap?.disallowed_urls ?? []) add(url, "robots.txt");
  for (const url of host.not_visited ?? []) add(url, "link");
  return [...known.values()].sort((a, b) => (a.url < b.url ? -1 : 1));
}

export interface Check {
  name: string;
  state: "partial" | "skipped" | "failed";
  reason: string;
}

/** Steps that did not run to their end, once each. The worst state wins. */
export function incompleteChecks(host: HostReport): Check[] {
  const order = ["partial", "skipped", "failed"];
  const checks = new Map<string, Check>();
  for (const { name, state, reason } of host.checks ?? []) {
    if (!order.includes(state)) continue;
    const former = checks.get(name);
    if (!former || order.indexOf(state) > order.indexOf(former.state))
      checks.set(name, { name, state: state as Check["state"], reason: reason ?? "" });
  }
  return [...checks.values()];
}
