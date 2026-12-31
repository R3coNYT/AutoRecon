"""Look for hidden directories and files with gobuster or ffuf."""
import json
import logging
import re
import shutil
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from core.crawler import normalize
from core.proc import run_tool

log = logging.getLogger("recon-audit")

# gobuster 3.8 writes "admin (Status: 301) [Size: 12] [--> /admin/]", older versions "/admin (Status: 301) …"
_LINE = re.compile(r"^(?:\x1b\[2K)?\s*(\S+)\s+\(Status:\s*(\d+)\)(?:\s*\[Size:\s*(\d+)\])?(?:\s*\[-->\s*(\S+)\])?")


_USUAL = re.compile(r"non existing urls.*?\(Length: (\d+)\)", re.S)
MAX_HITS = 500


def _wordlist_path() -> str | None:
    project_root = Path(__file__).resolve().parents[1]
    wl = project_root / "wordlists" / "File_Dir.txt"
    return str(wl) if wl.exists() else None


def run_dir_bruteforce(url: str, output_dir: Path = None, timeout: int = 120, problem=None, gentle=False) -> list:
    """
    Returns a list of {path, url, status, size, redirect}.
    problem(reason) is called when the search failed or could not try every name. gentle: few requests at once.
    """
    problem = problem or (lambda reason: None)
    threads = "4" if gentle else "20"
    wordlist = _wordlist_path()
    if not wordlist:
        log.warning("Wordlist not found — skipping dir bruteforce")
        problem("The list of names to try is missing")
        return []

    base = normalize(url).rstrip("/") + "/"
    gobuster, ffuf = shutil.which("gobuster"), shutil.which("ffuf")
    if gobuster:
        name, parse = "gobuster", _parse_gobuster
        cmd = [gobuster, "dir", "-u", base, "-w", wordlist, "-q", "--no-tls-validation", "-t", threads, "--timeout", "10s"]
    elif ffuf:
        name, parse = "ffuf", _parse_ffuf
        cmd = [ffuf, "-u", base + "FUZZ", "-w", wordlist, "-mc", "200,204,301,302,307,401,403", "-json", "-s", "-t", threads]
    else:
        log.info("Neither gobuster nor ffuf found — skipping dir bruteforce")
        return []

    started = time.monotonic()
    try:
        result = run_tool(cmd, timeout)
        # A site made of scripts gives its home page for every unknown address: look for the answers of another length
        usual = gobuster and _USUAL.search(result.stderr + result.stdout)
        if usual:
            result = run_tool([*cmd, "--exclude-length", usual[1]], max(10, timeout - (time.monotonic() - started)))
    except OSError as e:
        problem(f"{name} could not start: {e}")
        return []

    findings = list({entry["url"]: entry for entry in parse(result.stdout, base)}.values())
    if usual and len(findings) > MAX_HITS:
        log.warning("%s: unknown addresses of %s look like real ones", name, base)
        problem("This site gives almost the same answer for addresses that do not exist")
        return []
    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^\w.-]+", "_", base)[:60]
        (output_dir / f"{name}_{safe}.txt").write_text(result.stdout, encoding="utf-8")
    if result.timed_out:
        log.warning("%s stopped after %ss on %s: the end of the list was not tried", name, timeout, base)
        problem(f"Stopped after {timeout} s: the end of the list was not tried")
    elif result.code:
        reason = result.last_error()
        if "matches the provided options for non existing urls" in result.stderr:
            reason = "This site gives the same answer for addresses that do not exist"
        log.warning("%s failed on %s: %s", name, base, reason)
        problem(reason)
    return findings


def _entry(url: str, status, size, redirect) -> dict:
    return {"path": urlsplit(url).path or "/", "url": url, "status": status, "size": size, "redirect": redirect or None}


def _parse_gobuster(output: str, base: str) -> list:
    matches = filter(None, (_LINE.match(line) for line in output.splitlines()))
    return [_entry(urljoin(base, m[1].lstrip("/")), int(m[2]), int(m[3]) if m[3] else None, m[4]) for m in matches]


def _parse_ffuf(output: str, base: str) -> list:
    findings = []
    for line in output.splitlines():
        try:
            r = json.loads(line)
            findings.append(_entry(r["url"], r.get("status"), r.get("length"), r.get("redirectlocation")))
        except (ValueError, KeyError, TypeError):
            continue
    return findings
