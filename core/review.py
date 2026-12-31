"""What people decide about findings, and what changed between two scans of a target."""
import json
import logging
import os
from datetime import datetime
from pathlib import Path

from core import advice, history
from core.findings import SEVERITIES, cves_of, cvss, epss, every, merged_checks, place, severity_from_cvss

STATES = {"confirmed": "Confirmed", "false_positive": "False positive", "accepted": "Accepted risk"}
SET_ASIDE = ("false_positive", "accepted")
MAX_NOTE = 2000
MAX_CVES = 40
log = logging.getLogger("recon-audit")


# ── Decisions ─────────────────────────────────────────────────────────────────

def decisions(folder: Path) -> dict:
    """By key of the finding: state, note, date."""
    try:
        saved = json.loads((folder / history.DECISIONS).read_text(encoding="utf-8"))["decisions"]
        return {key: one for key, one in saved.items() if isinstance(one, dict) and one.get("state") in (*STATES, "")}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        # Going on would replace the work of someone with an empty file
        raise ValueError(f"The decisions about this target cannot be read: {folder / history.DECISIONS}") from None


def decide(folder: Path, key: str, state: str, note: str = "", version: str = None):
    """Keep a decision for every scan of this target. Without a state nor a note, the finding is to review again."""
    note = str(note or "").strip()[:MAX_NOTE]
    if state not in (*STATES, ""):
        raise ValueError(f"Unknown decision: {state}")
    saved, report = decisions(folder), history.read(folder, version)
    finding = next((f for f in every(report) if f["key"] == key), None)
    if finding is None:
        raise ValueError("This finding is no longer in the report.")
    if state or note:
        saved[key] = {"state": state, "note": note, "date": datetime.now().isoformat(timespec="seconds"),
                      "severity": finding["severity"], "urgent": bool(finding.get("urgent")), "cves": _ids(report, finding)}
    else:
        saved.pop(key, None)
    file = folder / history.DECISIONS
    temporary = file.with_name(file.name + ".tmp")
    temporary.write_text(json.dumps({"decisions": saved}, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(temporary, file)


def _ids(report: dict, finding: dict) -> list:
    if finding["category"] != "Vulnerable software":
        return []
    return sorted(str(cve.get("id")) for cve in cves_of(report["subdomains"][finding["host"]], finding))


def _worse(report: dict, finding: dict, decision: dict) -> bool:
    """Whether the finding became more serious than what someone looked at."""
    before = decision.get("severity")
    return bool(before in SEVERITIES and SEVERITIES.index(finding["severity"]) < SEVERITIES.index(before)
            or finding.get("urgent") and not decision.get("urgent")  # attackers started to use it
            or not set(_ids(report, finding)) <= set(decision.get("cves") or []))


def reviewed(report: dict, saved: dict) -> list[dict]:
    """Findings of a report, each with its state and its note. reopened: the state it had before it became worse."""
    found = []
    for f in every(report):
        decision = saved.get(f["key"]) or {}
        state = decision.get("state") or ""
        # What someone set aside must not hide a problem that this person never saw
        reopened = state if state in SET_ASIDE and _worse(report, f, decision) else ""
        found.append({**f, "state": "" if reopened else state, "note": str(decision.get("note") or ""), "reopened": reopened})
    return found


def to_handle(finding: dict) -> bool:
    """Whether a finding counts: not a simple information, and not set aside by someone."""
    return finding["severity"] != "info" and finding.get("state") not in SET_ASIDE


# ── Comparison ────────────────────────────────────────────────────────────────

# Step of the scan that looks for each category
_STEPS = {
    "SQL injection": "SQLi scan", "XSS": "XSS scan", "DOM XSS": "DOM XSS", "Known vulnerability": "Nuclei",
    "Vulnerable software": "CVE lookup", "Subdomain takeover": "Takeover check", "Exposed service": "Service checks",
    "Sensitive port": "Nmap", "Cloud storage": "Cloud buckets", "Abandoned storage": "Cloud buckets", "Token": "JWT analysis",
    "Secret in a script": "JS secrets", "DNS": "DNS audit", "Email spoofing": "DNS audit", "CORS": "CORS check",
    "HTTP method": "HTTP methods", "Open redirect": "Open redirect", "Security header": "Security headers",
    "Open folder": "Open folders", "Cookie": "Cookies", "No encryption": "HTTP probe", "Certificate": "HTTPX",
}
_WITHOUT_PORT = ("DNS", "Email spoofing", "Subdomain takeover")
_BY_PAGE = ("Open folder", "SQL injection", "XSS", "DOM XSS", "CORS", "HTTP method", "Open redirect")
_BY_SITE = ("Security header", "Cookie", "No encryption")
_BY_NMAP = ("Sensitive port", "Exposed service", "Vulnerable software")


def _ports(host: dict) -> set:
    return {port.get("port") for port in (host.get("nmap_structured") or {}).get("open_ports") or [] if isinstance(port, dict)}


def _pages(host: dict) -> set:
    urls = [page.get("url") for name in ("pages", "web_files", "httpx") for page in host.get(name) or []]
    urls += [url for form in host.get("login_forms") or [] for url in (form.get("page"), form.get("action"))]
    return {place(url) for url in urls if url}


def _step_problem(steps: dict, name: str) -> str | None:
    step = steps.get(name)
    if step is None:
        return f"{name} was not part of this scan"
    words = {"partial": "did not finish", "skipped": "did not run", "failed": "failed"}
    return f"{name} {words[step['state']]}" + (f": {step['reason']}" if step.get("reason") else "") if step["state"] in words else None


def not_checked(finding: dict, report: dict, other: dict) -> str | None:
    """
    Why this report, where the finding is missing, does not prove that the problem is absent. None when it was really checked.
    `other` is the report that has the finding.
    """
    category, name = finding["category"], finding["host"]
    host, before = report["subdomains"].get(name), other["subdomains"].get(name) or {}
    if not isinstance(host, dict):
        return "This host was not in this scan"
    steps = {step["name"]: step for step in merged_checks(host)}
    if category in _WITHOUT_PORT:
        return _step_problem(steps, _STEPS[category])
    if _ports(before) and not _ports(host):
        return _step_problem(steps, "Nmap") or "No port answered: the host may be off, or block the scan"

    mode = report.get("nmap")
    ports_problem = _step_problem(steps, "Nmap")
    if not ports_problem and not mode:
        ports_problem = "This former version did not keep which ports it looked at"
    elif not ports_problem and mode.get("mode") not in ("auto", "full") and mode != other.get("nmap"):
        ports_problem = "This scan did not look at the same ports"
    if not ports_problem and _port_of(finding) in _ports(before) - _ports(host):
        return None  # nothing answers there any more
    if category in _BY_NMAP and ports_problem:
        return ports_problem
    if category == "Certificate":
        return None if (host.get("tls") or {}).get("protocol") else "The certificate was not read"
    problem = _step_problem(steps, _STEPS[category])
    if problem:
        return problem
    if category in _BY_SITE and not host.get("http"):
        return "The site did not answer"
    if category in _BY_PAGE and place(finding["where"]) not in _pages(host):
        return "This page was not visited"
    return None


def _port_of(finding: dict) -> int | None:
    from urllib.parse import urlsplit
    if finding["category"] == "Sensitive port":
        return int(finding["where"].split("/")[0])
    # The address of a storage or of a script can be on another host
    if finding["category"] not in (*_BY_PAGE, "Known vulnerability", "No encryption"):
        return None
    try:
        parts = urlsplit(finding["where"])
        return parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None


def compare(report: dict, before: dict, saved: dict) -> dict:
    """
    What changed since the scan `before`. Only counts what needs attention.
    new: keys, with why the former scan could not see it, or None. gone: findings that are no longer there, although
    they were looked for again. unchecked: those that this scan cannot tell about, with the reason. known: how many remain.
    """
    now = {f["key"]: f for f in reviewed(report, saved) if to_handle(f)}
    then = {f["key"]: f for f in reviewed(before, saved) if to_handle(f)}
    # Its severity may have changed, or it may now be a simple information
    present = {f["key"] for f in every(report)}
    result = {"date": before.get("generated_at"), "known": len(now.keys() & then.keys()), "gone": [], "unchecked": [],
              "new": {key: not_checked(f, before, report) for key, f in now.items() if key not in then}}
    for key, f in then.items():
        if key not in present:
            reason = not_checked(f, report, before)
            if reason:
                result["unchecked"].append({**f, "reason": reason})
            else:
                result["gone"].append(f)
    return result


# ── For the app, the CLI and the PDF ──────────────────────────────────────────

def _cve(cve: dict) -> dict:
    return {"id": str(cve.get("id")), "score": cvss(cve), "severity": severity_from_cvss(cvss(cve)),
            "summary": " ".join(str(cve.get("description") or cve.get("summary") or "").split())[:400],
            "exploited": bool(cve.get("exploited_in_wild")), "epss": epss(cve), "fix": bool(cve.get("patch_available")),
            "confirmed": cve.get("confirmed") is not False}


def _older(scans: list, version: str = None) -> list:
    """The scans that a scan can be compared with, latest first."""
    date = next((scan["date"] for scan in scans if scan["id"] == version), None)
    return [scan for scan in scans if scan["hosts"] and scan["id"] != version and (date is None or scan["date"] < date)]


def examine(folder: Path, version: str = None, against: str = None) -> dict:
    """
    Everything to know about the findings of a scan: findings, advice, scans of the target, and what changed.
    version: a previous scan instead of the last one. against: the scan to compare with, by default the one before.
    """
    problem, report, error = None, None, None
    try:
        saved = decisions(folder)
    except ValueError as e:
        saved, problem = {}, str(e)
    try:
        report = history.read(folder, version)
    except ValueError as e:
        error = str(e)

    scans = history.previous(folder)
    older = _older(scans, version) if report else []
    chosen = next((scan["id"] for scan in older if scan["id"] == against), older[0]["id"] if older else None)
    changes = {**compare(report, history.read(folder, chosen), saved), "against": chosen} if chosen else None
    findings = reviewed(report, saved) if report else []
    for f in findings:
        if f["category"] == "Vulnerable software":
            f["cves"] = [_cve(cve) for cve in cves_of(report["subdomains"][f["host"]], f)[:MAX_CVES]]
    lang = advice.language()
    shown = {f["category"] for f in findings + (changes["unchecked"] + changes["gone"] if changes else [])}
    return {
        "findings": findings, "error": error, "problem": problem,
        "advice": {name: advice.of(name, lang) for name in sorted(shown)}, "labels": advice.LABELS[lang],
        "scans": scans, "comparable": [scan["id"] for scan in older], "changes": changes,
    }


def save_pdf(folder: Path, report: dict, file: Path = None):
    """Write report.pdf with the decisions and what changed since the previous scan."""
    from core.report_pdf import write_pdf
    saved, changes = {}, None
    try:
        saved = decisions(folder)
        older = _older(history.previous(folder)) if report.get("subdomains") else []
        changes = compare(report, history.read(folder, older[0]["id"]), saved) if older else None
    except Exception as e:
        # A former scan must not cost the report of this one
        log.warning("The report does not mention the former scans or decisions: %s", e)
    write_pdf(report, file or folder / "report.pdf", saved, changes)


def refresh_pdf(folder: Path):
    """Write report.pdf again if a decision was made since, or if it does not exist. Its network maps are kept."""
    from core import pdf_maps
    pdf, choices = folder / "report.pdf", folder / history.DECISIONS
    # The same time counts as newer: both files can be written in the same instant
    if pdf.exists() and not (choices.exists() and choices.stat().st_mtime >= pdf.stat().st_mtime):
        return
    report, temporary = history.read(folder), folder / "report.pdf.tmp"
    try:
        maps = pdf_maps.of(pdf) if pdf.exists() else None
        save_pdf(folder, report, temporary)
        if maps:
            pdf_maps.insert(temporary, maps).write(temporary)
        os.replace(temporary, pdf)
    except PermissionError:
        raise ValueError("The report is open in another program. Close it, then try again.") from None
    finally:
        temporary.unlink(missing_ok=True)
