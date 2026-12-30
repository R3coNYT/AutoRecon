export function duration(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = String(total % 60).padStart(2, "0");
  return h ? `${h}:${String(m).padStart(2, "0")}:${s}` : `${m}:${s}`;
}

export const date = (value: string | number | null) =>
  value === null || Number.isNaN(new Date(value).getTime())
    ? "Unknown date"
    : new Date(value).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });

/** With the time: several scans can be of the same day. */
export const dateTime = (value: string | number | null) =>
  value === null || Number.isNaN(new Date(value).getTime())
    ? "Unknown date"
    : `${date(value)}, ${new Date(value).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}`;

export const plural = (count: number, word: string) => `${count} ${word}${count === 1 ? "" : "s"}`;

/** Probability that a CVE is used in attacks within 30 days. */
export const chance = (value: number) => (value < 0.01 ? "Under 1%" : `${Math.round(value * 100)}%`);

export function fileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}
