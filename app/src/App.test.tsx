import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { App } from "./App";
import { ReportView } from "./screens/Report";
import type { Report } from "./lib/types";

afterEach(cleanup);

const report = (hosts: Report["hosts"]): Report => ({
  client: "c",
  target: "t.example",
  generatedAt: "2026-01-01T00:00:00",
  hosts,
  files: [],
});
const show = (hosts: Report["hosts"]) =>
  render(<ReportView report={report(hosts)} onBack={() => {}} onAgain={() => {}} />);

it("shows markup coming from a target as plain text", () => {
  const { container } = show({ "t.example": { httpx: [{ url: "http://t.example", title: "<img src=x><b>Hi</b>" }] } });
  fireEvent.click(screen.getByRole("tab", { name: /Web/ }));
  expect(screen.getByText("<img src=x><b>Hi</b>")).toBeTruthy();
  expect(container.querySelector("img, td b")).toBeNull();
});

it.each([
  ["no host", {}],
  ["an empty host", { a: {} }],
  ["null fields", { a: { risk: null, nmap_structured: null, httpx: null, cves: null, tls: null, cms: null } }],
])("opens every tab of a report with %s", (_, hosts) => {
  show(hosts as Report["hosts"]);
  for (const name of [/Vulnerabilities/, /Web/, /Files/, /Overview/]) fireEvent.click(screen.getByRole("tab", { name }));
  expect(screen.getByText("No open port was found.")).toBeTruthy();
});

it("shows why a port scan failed instead of claiming there are no ports", () => {
  show({ a: { nmap_structured: { open_ports: [], error: "Nmap scan timed out." } } });
  expect(screen.getByRole("alert").textContent).toBe("Nmap scan timed out.");
  expect(screen.queryByText("No open port was found.")).toBeNull();
});

it("refuses an invalid target, then starts and stops a scan", () => {
  vi.useFakeTimers();
  render(<App />);
  fireEvent.click(screen.getByRole("button", { name: "Start scan" }));
  expect(screen.getByRole("alert").textContent).toMatch(/Enter an IP/);

  fireEvent.change(screen.getByLabelText("Target"), { target: { value: "10.0.0.5" } });
  fireEvent.click(screen.getByRole("button", { name: "Start scan" }));
  expect(screen.getByText("Running")).toBeTruthy();

  fireEvent.click(screen.getByRole("button", { name: "Stop scan" }));
  fireEvent.click(screen.getByRole("button", { name: "Stop now" }));
  expect(screen.getByRole("button", { name: "Stopping…" })).toBeTruthy();
  vi.useRealTimers();
});
