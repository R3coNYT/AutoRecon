import { expect, it } from "vitest";
import { incompleteChecks, siteMap } from "./sitemap";

it("joins what every step found, one line per address", () => {
  const pages = siteMap({
    httpx: [{ url: "https://a.example:443", status_code: 200, title: "Home" }],
    pages: [{ url: "https://a.example/", status: 200, found: "start" }, { url: "https://a.example/x#top", status: 200, title: "X" }],
    web_files: [{ url: "https://a.example/out", status: 302, redirects_to: "https://b.example/", found: "link" }],
    robots_sitemap: { sitemap_urls: ["https://a.example/x"], disallowed_urls: null },
    dir_bruteforce: [{ url: "https://a.example/admin", status: 403 }, {}],
    not_visited: ["https://a.example/deep", "not an address"],
  });
  expect(pages).toEqual([
    { url: "https://a.example/", status: 200, about: "Home", found: ["start"] },
    { url: "https://a.example/admin", status: 403, about: "", found: ["directory search"] },
    { url: "https://a.example/deep", status: undefined, about: "", found: ["link"] },
    { url: "https://a.example/out", status: 302, about: "Redirects to https://b.example/", found: ["link"] },
    { url: "https://a.example/x", status: 200, about: "X", found: ["link", "sitemap"] },
  ]);
  expect(siteMap({ pages: null })).toEqual([]);
  expect(siteMap({ pages: [{ url: "https://a.example/me", found: "scope", login: "demo" }] })[0].found).toEqual(["scope", "account"]);
});

it("keeps the worst state of a check that ran on several addresses", () => {
  const checks = [{ name: "A", state: "failed", reason: "r" }, { name: "A", state: "partial" }, { name: "B", state: "done" }];
  expect(incompleteChecks({ checks })).toEqual([{ name: "A", state: "failed", reason: "r" }]);
});
