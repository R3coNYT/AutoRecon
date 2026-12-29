"""The checks of a scan that can be turned off. Same names and order as app/src/lib/options.ts."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Check:
    group: str
    key: str
    label: str
    switch: str  # of main.py, turns it off
    tool: str | None = None  # it finds nothing without this tool of core/tools.py


CHECKS = [
    Check("Discovery", "theharvester", "Public emails and hosts", "--no-theharvester", "theHarvester"),
    Check("Discovery", "dns", "DNS security", "--no-dns-audit"),
    Check("Discovery", "takeover", "Subdomain takeover", "--no-takeover"),
    Check("Discovery", "shodan", "Shodan lookup", "--no-shodan"),
    Check("Discovery", "service_checks", "Service checks (FTP, SSH, Redis…)", "--no-service-checks"),
    Check("Web", "crawl", "Crawl pages", "--no-crawl"),
    Check("Web", "dir_bruteforce", "Hidden directories", "--no-dir-bruteforce", "gobuster"),
    Check("Web", "param_discovery", "Hidden parameters", "--no-param-discovery", "arjun"),
    Check("Web", "screenshot", "Screenshots", "--no-screenshot", "gowitness"),
    Check("Web", "cloud_buckets", "Cloud storage buckets", "--no-cloud-buckets"),
    Check("Vulnerabilities", "xss", "Reflected XSS", "--no-xss"),
    Check("Vulnerabilities", "dom_xss", "DOM XSS", "--no-dom-xss", "Chromium"),
    Check("Vulnerabilities", "sqli", "SQL injection", "--no-sqli", "sqlmap"),
    Check("Vulnerabilities", "jwt", "JWT tokens", "--no-jwt"),
    Check("Vulnerabilities", "nvd", "CVE lookup", "--no-nvd"),
]

# Tools of the steps that cannot be turned off
ALWAYS_USED = ("masscan", "httpx", "nuclei")


def forbidden(check: Check, scope: dict | None) -> bool:
    """The engine leaves these out when the scope forbids mass fuzzing."""
    return check.key in ("dir_bruteforce", "param_discovery") and "fuzz" in (scope or {}).get("rules", [])
