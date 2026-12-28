const IPV4 = /^(\d{1,3})(\.\d{1,3}){3}$/;
// Same rule as the engine, except that digits and dots alone are a mistyped address
const HOSTNAME = /^(?=.{1,253}$)(?![\d.]+$)[a-z0-9_][a-z0-9_-]{0,62}(\.[a-z0-9_][a-z0-9_-]{0,62})*$/i;

const isIpv4 = (value: string) =>
  IPV4.test(value) && value.split(".").every((part) => Number(part) <= 255);

function isIpv6(value: string): boolean {
  if (!value.includes(":")) return false;
  try {
    new URL(`http://[${value}]/`);
    return true;
  } catch {
    return false;
  }
}

/** Returns what is wrong with a target, or null when it can be scanned. */
export function validateTarget(raw: string): string | null {
  const value = raw.trim();
  if (!value) return "Enter an IP address, a domain or a CIDR range.";
  if (/^[a-z]+:\/\//i.test(value)) {
    const host = value.replace(/^[a-z]+:\/\//i, "").split(/[/:?#]/)[0];
    return host ? `Enter the host only: ${host}` : "Enter the host only, without http://.";
  }
  const [address, prefix, ...rest] = value.split("/");
  if (prefix !== undefined) {
    const max = isIpv4(address) ? 32 : isIpv6(address) ? 128 : 0;
    const valid = max > 0 && rest.length === 0 && /^\d+$/.test(prefix) && Number(prefix) <= max;
    return valid ? null : "This range is not valid. Example: 192.168.1.0/24";
  }
  if (isIpv4(value) || isIpv6(value) || HOSTNAME.test(value)) return null;
  return "This is not a valid IP address or domain.";
}

const OUTPUT_OPTION = /^-o[XNGSA]/;

/** Returns what is wrong with custom Nmap arguments, or null. Empty is valid. */
export function validateNmapArgs(raw: string): string | null {
  const withoutQuoted = raw.replace(/"[^"]*"|'[^']*'/g, "q");
  if (/["']/.test(withoutQuoted)) return "A quote is not closed.";
  const output = withoutQuoted.split(/\s+/).find((arg) => OUTPUT_OPTION.test(arg));
  if (output) return `Remove ${output.slice(0, 3)}: AutoRecon sets the output file itself.`;
  return null;
}
