"""
Measures what AutoRecon detects: scans a deliberately vulnerable site, started in a local container, and compares the
findings with what is known about it. Needs Docker and the scanning tools.

    python tests/detection/measure.py              prints the result
    python tests/detection/measure.py --write      also updates docs/DETECTION.md
    python tests/detection/measure.py --report F   compares the report.json of a former run, without scanning

The site only listens on this computer, and is removed at the end.
"""
import argparse
import json
import re
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))

from core import findings  # noqa: E402

CONTAINER = "autorecon-detection"
# About the address, the DNS or outside services: they say nothing about the site
LEFT_OUT = ["--no-shodan", "--no-theharvester", "--no-takeover", "--no-dns-audit", "--no-cloud-buckets", "--no-screenshot", "--no-nvd"]


# ── Comparison ────────────────────────────────────────────────────────────────

def matches(rule: dict, finding: dict) -> bool:
    """A rule names a category, and words to find in the title, the address or the evidence."""
    text = " ".join([finding["title"], finding["where"], finding["evidence"]])
    return finding["category"] in rule["categories"] and bool(re.search(rule.get("text", ""), text, re.I))


def compare(report: dict, known: dict) -> dict:
    """
    found and missed: the known problems. wrong: findings that match a known mistake. unknown: findings that someone
    must look at, then add to the file of the site. Simple information is left out.
    """
    seen = [f for f in findings.every(report) if f["severity"] != "info"]
    problems = [{**p, "by": [f for f in seen if matches(p, f)]} for p in known["problems"]]
    wrong = [{**f, "why": rule["why"]} for f in seen for rule in known["mistakes"] if matches(rule, f)]
    explained = {f["key"] for p in problems for f in p["by"]} | {f["key"] for f in wrong}
    return {"found": [p for p in problems if p["by"]], "missed": [p for p in problems if not p["by"]], "wrong": wrong,
            "unknown": [f for f in seen if f["key"] not in explained]}


def to_text(result: dict, known: dict, report: dict) -> str:
    """The page of docs/DETECTION.md."""
    total = len(result["found"]) + len(result["missed"])
    cell = lambda text: str(text).replace("|", "\\|")
    lines = [
        "# What AutoRecon detects", "",
        f"Measured on {date.today():%d %B %Y} with the engine {(ROOT / 'core/VERSION').read_text().strip()}, on "
        f"[{known['name']}]({known['about']}) {known['version']}, a site made vulnerable on purpose. It ran in a local container.", "",
        "Run `python tests/detection/measure.py --write` to measure again. This file is written by that script.", "",
        "| | |", "|------|------|",
        f"| Known problems found | **{len(result['found'])} of {total}** |",
        f"| Wrong findings | **{len(result['wrong'])}** |",
        *([f"| Findings to look at | **{len(result['unknown'])}** |"] if result["unknown"] else []),
        "", "## Found", "", "| Problem | Shown as |", "|------|------|",
        *(f"| {cell(p['name'])} | {cell(p['by'][0]['category'])}: {cell(p['by'][0]['title'])} |" for p in result["found"]),
        "", "## Missed", "", "| Problem | Why |", "|------|------|",
        *(f"| {cell(p['name'])} | {cell(p.get('missed', 'Unknown'))} |" for p in result["missed"]),
    ]
    if result["wrong"]:
        lines += ["", "## Wrong", "", "| Finding | Why it is wrong |", "|------|------|",
                  *(f"| {cell(f['category'])}: {cell(f['title'])} {cell(f['where'])} | {cell(f['why'])} |" for f in result["wrong"])]
    if result["unknown"]:
        lines += ["", "## To look at", "", *(f"- {f['severity']}, {f['category']}: {f['title']} {f['where']}" for f in result["unknown"])]
    lines += ["", "## Outside what AutoRecon looks for", "", known["outside"], ""]
    not_run = [f"{c['name']} ({c.get('reason') or c['state']})" for host in report["subdomains"].values()
               for c in findings.merged_checks(host) if c["state"] != "done"]
    if not_run:
        lines += ["## Checks that did not run in full", "", *(f"- {text}" for text in not_run), ""]
    return "\n".join(lines)


# ── Scan ──────────────────────────────────────────────────────────────────────

def docker(*args) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"Docker cannot do this: {done.stderr.strip()}")
    return done.stdout.strip()


def start(known: dict) -> str:
    port = known["port"]
    # Only reachable from this computer. It starts again by itself: this site can run out of memory during a scan
    # More memory makes that rarer. A check that runs while the site starts again sees nothing
    docker("run", "-d", "--restart", "always", "--memory", "5g", "--name", CONTAINER, "-e", "NODE_OPTIONS=--max-old-space-size=4096",
           "-p", f"127.0.0.1:{port}:{port}", known["image"])
    site = f"http://127.0.0.1:{port}"
    for _ in range(90):
        try:
            if requests.get(site, timeout=2).ok:
                return site
        except requests.RequestException:
            pass
        time.sleep(1)
    raise SystemExit("The site did not start.")


def session(site: str) -> str:
    """The token of a new account of the site, made for this scan."""
    user = {"email": f"{secrets.token_hex(4)}@example.com", "password": secrets.token_urlsafe(12)}
    made = requests.post(f"{site}/api/Users/", json={**user, "passwordRepeat": user["password"], "securityAnswer": "none",
                                                     "securityQuestion": {"id": 1}}, timeout=10)
    made.raise_for_status()
    return requests.post(f"{site}/rest/user/login", json=user, timeout=10).json()["authentication"]["token"]


def scan(site: str, known: dict, folder: Path):
    brief = folder / "scope.txt"
    brief.write_text(f"Targets\n{site}/ # login: visitor / token: {session(site)}\n", encoding="utf-8")
    try:
        subprocess.run([sys.executable, str(ROOT / "main.py"), "-t", "127.0.0.1", "--output-dir", str(folder / "scan"), "--scope", str(brief),
                        f"--nmap-args=-sV -Pn -p {known['port']}", *LEFT_OUT], check=True, cwd=ROOT)
    finally:
        brief.unlink()


def main():
    parser = argparse.ArgumentParser(description="Measures what AutoRecon detects on a vulnerable site.")
    parser.add_argument("--site", default="juice_shop", help="File of this folder that describes the site")
    parser.add_argument("--report", type=Path, help="Compare this report.json instead of scanning")
    parser.add_argument("--output", type=Path, help="Keep the scan in this folder")
    parser.add_argument("--write", action="store_true", help="Update docs/DETECTION.md")
    args = parser.parse_args()
    known = json.loads((HERE / f"{args.site}.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as temporary:
        file = args.report
        if not file:
            folder = args.output or Path(temporary)
            folder.mkdir(parents=True, exist_ok=True)
            try:
                scan(start(known), known, folder)
            finally:
                subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
            file = folder / "scan" / "report.json"
        report = json.loads(file.read_text(encoding="utf-8"))
    text = to_text(compare(report, known), known, report)
    sys.stdout.reconfigure(encoding="utf-8")
    print(text)
    if args.write:
        (ROOT / "docs/DETECTION.md").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
