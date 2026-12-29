import { plural } from "./format";
import type { Rule, Scope } from "./types";

export const EMPTY_SCOPE: Scope = {
  targets: [], credentials: [], technologies: [], outOfScope: [], rules: [], forbidden: [],
};

export const RULES: { key: Rule; label: string; effect: string }[] = [
  { key: "dos", label: "No denial of service", effect: "Nuclei leaves out the checks that can stop a service" },
  { key: "load", label: "No load testing", effect: "Fewer requests at once, so the scan takes longer" },
  { key: "fuzz", label: "No mass fuzzing", effect: "Hidden directories and parameters are not searched" },
  { key: "forms", label: "No form is submitted", effect: "No order, message or email can be sent by a test" },
];

/** Undefined when there is nothing in it. */
export function summary(scope: Scope): string | undefined {
  const rules = scope.rules.length || scope.forbidden.length;
  const parts = [
    scope.targets.length && plural(scope.targets.length, "target"),
    scope.credentials.length && plural(scope.credentials.length, "account"),
    scope.technologies.length && `${scope.technologies.length} known ${scope.technologies.length > 1 ? "technologies" : "technology"}`,
    scope.outOfScope.length && `${scope.outOfScope.length} out of scope`,
    rules && plural(rules, "rule"),
  ].filter(Boolean);
  return parts.join(", ") || undefined;
}

export const lines = (text: string) =>
  [...new Set(text.split("\n").map((line) => line.trim()).filter(Boolean))];

/** Host of the first page or name of a scope, to fill in an empty target. */
export function mainTarget(scope: Scope): string | undefined {
  const first = scope.targets.find((target) => !target.startsWith("*."));
  if (!first?.includes("://")) return first;
  try {
    return new URL(first).hostname;
  } catch {
    return undefined;
  }
}

/** The engine writes the name of a client this way. */
export const folderName = (client: string) => client.replace(/[^a-zA-Z0-9._-]/g, "_");
