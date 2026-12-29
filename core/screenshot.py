"""Web service screenshots using gowitness."""

import json
import logging
import shutil
import threading
from pathlib import Path

from core.proc import run_tool

log = logging.getLogger("recon-audit")
_running = threading.Semaphore(2)  # each one starts a browser


def run_screenshots(urls: list, base_dir: Path, name: str, timeout: int = 20, problem=None) -> list:
    """
    Capture the given URLs into base_dir/screenshots/<name>/.
    Returns a list of {url, title, status, screenshot_path}, where the path is relative to base_dir.
    problem(reason) is called when captures are missing.
    """
    problem = problem or (lambda reason: None)
    gowitness = shutil.which("gowitness")
    if not gowitness:
        log.info("gowitness not found — screenshots skipped")
        return []
    if not urls:
        return []

    folder = base_dir / "screenshots" / name
    folder.mkdir(parents=True, exist_ok=True)
    index = folder / "captures.jsonl"
    index.unlink(missing_ok=True)

    # "scan file" and its index came with gowitness 3
    cmd = [gowitness, "scan", "file", "-f", "-", "-s", str(folder), "-T", str(timeout),
           "--write-jsonl", "--write-jsonl-file", str(index)]
    try:
        with _running:
            result = run_tool(cmd, timeout * len(urls) + 30, "\n".join(urls) + "\n")
    except OSError as e:
        log.warning("gowitness could not start: %s", e)
        problem(f"gowitness could not start: {e}")
        return []

    shots = []
    for line in index.read_text(encoding="utf-8", errors="replace").splitlines() if index.exists() else []:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        file = folder / Path(entry.get("file_name") or "missing").name
        if not entry.get("failed") and file.is_file():
            shots.append({"url": entry.get("url", ""), "title": entry.get("title", ""),
                          "status": entry.get("response_code"),
                          "screenshot_path": file.relative_to(base_dir).as_posix()})
    index.unlink(missing_ok=True)

    if result.code:
        log.warning("gowitness failed: %s", result.last_error())
        problem(result.last_error())
    elif len(shots) < len(urls):
        problem(f"{len(urls) - len(shots)} of {len(urls)} pages could not be captured")
    return shots
