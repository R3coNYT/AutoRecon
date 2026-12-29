"""Look for known vulnerabilities with nuclei."""
import json
import logging
import os
import shutil
import threading

from core.proc import run_tool

log = logging.getLogger("recon-audit")

NUCLEI_BIN = shutil.which("nuclei") or "C:/Tools/bin/nuclei.exe"
NUCLEI_TIMEOUT = int(os.environ.get("NUCLEI_TIMEOUT", 900))
# Each one takes about 1 GB of memory, and a network scan analyses many hosts together
_running = threading.Semaphore(2)


def run_nuclei(targets, output_dir=None, target_name=None, severity=None, problem=None, timeout=None):
    """problem(reason) is called when nuclei failed or was stopped before the end."""
    problem = problem or (lambda reason: None)
    timeout = timeout or NUCLEI_TIMEOUT
    if isinstance(targets, list):
        targets = "\n".join(targets)

    # -jsonl replaced -json in nuclei 3
    cmd = [NUCLEI_BIN, "-jsonl", "-silent", "-omit-raw", "-omit-template"]
    if severity:
        cmd += ["-severity", severity]

    try:
        with _running:
            result = run_tool(cmd, timeout, targets)
    except OSError as e:
        log.warning("nuclei could not start: %s", e)
        problem(f"nuclei could not start: {e}")
        return []

    vulns = []
    for line in result.stdout.splitlines():
        try:
            found = json.loads(line)
        except ValueError:
            continue
        if isinstance(found, dict):
            vulns.append(found)

    if result.timed_out:
        log.warning("nuclei stopped after %ss: the last checks did not run", timeout)
        problem(f"Stopped after {timeout // 60} min: the last checks did not run")
    elif result.code:
        log.warning("nuclei failed: %s", result.last_error())
        problem(result.last_error())

    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        file_name = f"nuclei_{target_name}.json" if target_name else "nuclei.json"
        with open(output_dir / file_name, "w", encoding="utf-8") as f:
            json.dump(vulns, f, indent=2)

    return vulns
