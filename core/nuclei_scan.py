"""Look for known vulnerabilities with nuclei."""
import json
import logging
import os
import shutil
import threading

from core.proc import run_tool

log = logging.getLogger("recon-audit")

NUCLEI_BIN = shutil.which("nuclei") or "C:/Tools/bin/nuclei.exe"
# For the whole step, whatever its size. Without it, see time_for()
NUCLEI_TIMEOUT = int(os.environ.get("NUCLEI_TIMEOUT") or 0)
MAX_TIMEOUT = 3 * 3600
# Each one takes about 1 GB of memory, and a network scan analyses many hosts together
_running = threading.Semaphore(2)


def limits_of(scope) -> list:
    """Arguments that keep nuclei inside a scope (core/scope.py)."""
    limits, tags = [], []
    if scope.forbids("dos"):
        tags.append("dos")
    if scope.forbids("fuzz"):
        tags += ["fuzz", "fuzzing", "bruteforce", "brute-force"]
    if scope.forbids("forms"):
        tags += ["default-login", "intrusive"]
    if tags:
        limits += ["-exclude-tags", ",".join(tags)]
    if scope.forbids("load"):
        limits += ["-rate-limit", "30", "-concurrency", "5"]
    if scope.exclusions:
        limits.append("-disable-redirects")
    return limits


def time_for(count: int, limits=()) -> int:
    """
    Seconds for a number of addresses. Each one gets about 22,000 requests: 6 minutes at full speed, and 15 at least
    with the limit of 30 per second. Slow sites take longer, and the general checks run last: stopping early loses them.
    """
    each = 45 * 60 if "-rate-limit" in limits else 15 * 60
    return min(max(count, 1) * each, MAX_TIMEOUT)


def run_nuclei(targets, output_dir=None, target_name=None, severity=None, problem=None, timeout=None, limits=()):
    """
    problem(reason) is called when nuclei failed or was stopped before the end.
    limits: more arguments, see limits_of().
    """
    problem = problem or (lambda reason: None)
    if isinstance(targets, list):
        targets = "\n".join(targets)
    timeout = timeout or NUCLEI_TIMEOUT or time_for(len(targets.split()), limits)

    # -jsonl replaced -json in nuclei 3
    cmd = [NUCLEI_BIN, "-jsonl", "-silent", "-omit-raw", "-omit-template", *limits]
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
