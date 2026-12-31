"""
Extract potential secrets from JavaScript files found during crawling.
Searches for API keys, tokens, hardcoded credentials using known regex patterns.
"""

import re
import logging
import requests
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

log = logging.getLogger("recon-audit")
UA = {"User-Agent": "ReconAudit/1.0"}

# Not here: the identifiers that a site gives to its visitors by design, such as a Google OAuth client ID
SECRET_PATTERNS = [
    ("AWS Access Key",      r"AKIA[0-9A-Z]{16}"),
    ("AWS Secret Key",      r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]"),
    ("Google API Key",      r"AIza[0-9A-Za-z\-_]{35}"),
    ("GitHub Token",        r"ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}"),
    ("Bearer Token",        r"(?i)bearer\s+[a-zA-Z0-9\-_=]{20,}"),
    ("Private Key",         r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("Generic API Key",     r"(?i)(api[_\-]?key|apikey|api[_\-]?secret)['\"\s]*[:=]['\"\s]*([a-zA-Z0-9\-_]{16,64})"),
    ("Generic Password",    r"(?i)(password|passwd|pwd)['\"\s]*[:=]['\"\s]*['\"]([^'\"]{8,64})['\"]"),
    ("Generic Token",       r"(?i)(token|secret|auth)['\"\s]*[:=]['\"\s]*['\"]([a-zA-Z0-9\-_\.]{16,128})['\"]"),
    ("Stripe Key",          r"(?:r|s)k_(?:live|test)_[0-9a-zA-Z]{24}"),
    ("Slack Token",         r"xox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[a-zA-Z0-9]{24}"),
    ("Twilio SID",          r"AC[a-z0-9]{32}"),
    # A whole address: "admin" or "dev" alone are ordinary words
    ("Internal Endpoint",   r"https?://(?:localhost|127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}"
                            r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|[a-z0-9.-]+\.(?:internal|intranet|local|lan|corp))"
                            r"(?![\w.-])[^\s\"'<>`)]*"),
]

SKIP_PATTERNS = [
    re.compile(r"example\.com", re.IGNORECASE),
    re.compile(r"placeholder", re.IGNORECASE),
    re.compile(r"lorem\s+ipsum", re.IGNORECASE),
    re.compile(r"YOUR_API_KEY", re.IGNORECASE),
    re.compile(r"INSERT_KEY_HERE", re.IGNORECASE),
    re.compile(r"<[^>]+>"),  # HTML tags embedded in match
]


def _script_urls(page: dict, timeout: int) -> list:
    """Same-origin <script src=...> URLs of a page."""
    try:
        url, html = page["url"], page.get("html")
        if html is None:
            html = requests.get(url, timeout=timeout, headers=UA).text
        soup = BeautifulSoup(html, "html.parser")
        origin = urlparse(url).netloc
        return [
            urljoin(url, tag["src"])
            for tag in soup.find_all("script", src=True)
            if tag.get("src") and urlparse(urljoin(url, tag["src"])).netloc == origin
        ]
    except Exception:
        return []


def _scan_content(content: str, source_url: str) -> list:
    findings = []
    for name, pattern in SECRET_PATTERNS:
        try:
            for m in re.finditer(pattern, content):
                match_str = m.group(0)
                if any(fp.search(match_str) for fp in SKIP_PATTERNS):
                    continue
                findings.append({
                    "type": name,
                    "match": match_str[:150],
                    "source": source_url,
                    "context": content[max(0, m.start() - 30):m.end() + 30].strip()[:200],
                })
        except Exception:
            pass
    return findings


def load_scripts(pages: list, timeout: int = 8) -> dict:
    """Content of the scripts that the pages load from their own site, by address."""
    scripts, asked = {}, set()
    for page in pages[:50]:
        for url in _script_urls(page, timeout)[:20]:
            if url in asked:
                continue
            asked.add(url)
            try:
                r = requests.get(url, timeout=timeout, headers=UA)
                if r.status_code == 200 and len(r.content) < 2_000_000:
                    scripts[url] = r.text
            except requests.RequestException:
                continue
    return scripts


def scan_js_secrets(scripts: dict) -> list:
    """What looks like a secret in the scripts of load_scripts(), once each."""
    all_findings = [finding for url, content in scripts.items() for finding in _scan_content(content, url)]

    # Deduplicate by (type, match prefix)
    seen = set()
    unique = []
    for f in all_findings:
        key = (f["type"], f["match"][:50])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
