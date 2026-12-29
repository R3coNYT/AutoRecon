"""
Parameter discovery via arjun.
Discovers hidden/undocumented GET & POST parameters on web endpoints.
Falls back gracefully if arjun is not installed.
"""
import json
import logging
import shutil
import tempfile
from pathlib import Path

from core.proc import run_tool

log = logging.getLogger("recon-audit")


def _arjun_available() -> bool:
    return shutil.which("arjun") is not None


def run_param_discovery(urls: list[str], timeout: int = 120, problem=None) -> list[dict]:
    """
    Run arjun against each URL. problem(reason) is called when a URL could not be checked.

    Returns list of findings:
    [
      {
        "url": "http://example.com/api/user",
        "method": "GET",
        "parameters": ["id", "token", "debug"],
      }
    ]
    """
    problem = problem or (lambda reason: None)
    if not _arjun_available():
        log.debug("arjun not found — skipping parameter discovery")
        return []

    findings = []
    with tempfile.TemporaryDirectory() as tmp:
        for number, url in enumerate(urls):
            out_file = Path(tmp) / f"{number}.json"
            # Without --stable, whose pauses never let arjun finish in time
            cmd = [shutil.which("arjun"), "-u", url, "-oJ", str(out_file), "-t", "5", "-q"]
            try:
                result = run_tool(cmd, timeout)
            except OSError as e:
                log.warning("arjun error on %s: %s", url, e)
                problem(f"arjun could not start: {e}")
                return findings
            if result.timed_out:
                log.warning("arjun timed out on %s", url)
                problem(f"Stopped after {timeout} s on {url}")
                continue
            if out_file.exists():  # only written when something was found
                try:
                    found = _parse(json.loads(out_file.read_text(encoding="utf-8")))
                except (ValueError, AttributeError) as e:
                    log.warning("arjun output parse error for %s: %s", url, e)
                    problem(f"The answer of arjun for {url} could not be read")
                    continue
                findings += found
                log.info("arjun found params on %s: %s", url, [f["parameters"] for f in found])
    return findings


def _parse(data: dict) -> list[dict]:
    """arjun writes {url: {"method": "GET", "params": [...], "headers": {...}}}."""
    return [{"url": url, "method": entry.get("method", "GET"), "parameters": entry["params"]}
            for url, entry in data.items() if entry.get("params")]
