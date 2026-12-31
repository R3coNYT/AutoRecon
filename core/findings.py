"""One list of findings from everything a scan checks. core/advice.py says how to fix each kind."""
import hashlib
from datetime import datetime
from urllib.parse import urlsplit

SEVERITIES = ("critical", "high", "medium", "low", "info")

SENSITIVE_PORTS = {
    21: "FTP", 23: "Telnet", 445: "Windows file sharing", 1433: "SQL Server", 3306: "MySQL", 3389: "Remote Desktop",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 27017: "MongoDB",
}


def cvss(cve: dict) -> float | None:
    """The score of a CVE, in the current or the former format of the reports."""
    score = cve.get("cvss_score")
    if score is None:
        score = (cve.get("cvss") or {}).get("score")
    try:
        return float(score)
    except (TypeError, ValueError):
        return None


def severity_from_cvss(score: float | None) -> str:
    if not score:
        return "info"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


# From this probability, a CVE counts as one that is already used in attacks
LIKELY = 0.5


def epss(cve: dict) -> float | None:
    """Probability that this CVE is used in attacks within 30 days. Absent from reports made before the engine 1.5."""
    value = cve.get("epss")
    return float(value) if isinstance(value, (int, float)) else None


def danger(cve: dict) -> tuple:
    """Sorts CVEs, the most dangerous first: used in real attacks, then likely to be, then severe on paper."""
    # Whole percents: under one percent, the severity says more than the probability
    return not cve.get("exploited_in_wild"), -round(epss(cve) or 0, 2), -(cvss(cve) or 0)


def attack_risk(cve: dict) -> str:
    """The same in words, empty when nothing is known."""
    if cve.get("exploited_in_wild"):
        return "used in real attacks"
    chance = epss(cve)
    if chance is None:
        return ""
    return f"{f'{chance:.0%}' if chance >= 0.01 else 'under 1%'} risk of attack within 30 days"


def _severity(name, default) -> str:
    name = str(name or default).lower()
    return name if name in SEVERITIES else "info"


def _list(value) -> list:
    return [item for item in value or [] if isinstance(item, dict)] if isinstance(value, (list, tuple)) else []


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def tls_problem(tls: dict) -> str | None:
    if tls.get("cert_expired"):
        return "The certificate has expired"
    if tls.get("trusted") is False:
        return f"The certificate is not trusted: {tls.get('trust_error') or 'unknown reason'}"
    # Reports made before 1.1 only kept the error
    if "CERTIFICATE_VERIFY_FAILED" in str(tls.get("error")):
        return "The certificate is not trusted"
    return None


def place(url) -> str:
    """An address without its parameters, whose values change from one scan to the next."""
    text = str(url or "")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return text
    if not parts.hostname:
        return text.split("?")[0]
    standard = port in (None, {"http": 80, "https": 443}.get(parts.scheme))
    return f"{parts.scheme}://{parts.hostname}{'' if standard else f':{port}'}{parts.path or '/'}"


def collect(host: dict) -> list[dict]:
    """
    Findings of a host, most severe first: severity, category, title, where, evidence, links, confirmed, fix, key.
    `where` is empty when the finding is about the host itself. `fix` is what the check itself advises, if anything.
    `key` names the same problem in every scan: it leaves out what changes, such as versions of rules or numbers.
    """
    found = {}

    def add(severity, category, title, where="", evidence="", links=(), confirmed=True, key=(), fix="", **more):
        name = " | ".join([category, *(str(part or "") for part in key)])
        finding = {"severity": severity, "category": category, "title": str(title), "where": str(where or ""),
                   "evidence": str(evidence or ""), "links": [str(link) for link in links], "confirmed": confirmed,
                   "fix": " ".join(str(fix or "").split()), "key": name, **more}
        known = found.get(name)
        if not known:
            found[name] = finding
            return
        # The same problem seen in several ways, such as two techniques on one parameter: shown once
        worst, other = sorted((known, finding), key=lambda f: SEVERITIES.index(f["severity"]))
        texts = dict.fromkeys(filter(None, [worst["evidence"], other["evidence"]]))
        found[name] = {**worst, "evidence": worst["evidence"] if other["evidence"] in worst["evidence"] else "\n".join(texts),
                       "links": list(dict.fromkeys(worst["links"] + other["links"])),
                       "confirmed": worst["confirmed"] or other["confirmed"]}

    for f in _list(host.get("sqli_findings")):
        details = [f.get("technique"), f.get("evidence"), f.get("db_type") and f"Database: {f['db_type']}"]
        add("critical", "SQL injection", f"SQL injection in “{f.get('parameter') or 'unknown'}” ({f.get('method') or 'GET'})",
            f.get("url"), ". ".join(filter(None, details)), key=(f.get("method") or "GET", f.get("parameter"), place(f.get("url"))))
    for f in _list(host.get("xss_findings")):
        add("high", "XSS", f"Reflected text in “{f.get('parameter') or 'unknown'}” ({f.get('method') or 'GET'})", f.get("url"),
            f.get("payload"), confirmed=False, key=(f.get("method") or "GET", f.get("parameter"), place(f.get("url"))))
    for f in _list(host.get("dom_xss")):
        add("high", "DOM XSS", f"Code run by the page ({f.get('context') or 'unknown source'})", f.get("url"), f.get("payload"),
            key=(f.get("context"), place(f.get("url"))))

    # One answer per header or version: joined for each address
    templates = {}
    for f in _list(host.get("nuclei")):
        name = _dict(f.get("info")).get("name") or f.get("template-id") or "Unnamed check"
        templates.setdefault((name, f.get("matched-at") or f.get("url")), []).append(f)
    for (name, _), same in templates.items():
        f, info = same[0], _dict(same[0].get("info"))
        matched = list(dict.fromkeys(str(one["matcher-name"]) for one in same if one.get("matcher-name")))
        if matched:
            name = f"{name} ({', '.join(matched)})"
        extracted = ", ".join(dict.fromkeys(str(value) for one in same for value in one.get("extracted-results") or []))
        text = " ".join(str(info.get("description") or "").split())
        references = info.get("reference") or []
        add(_severity(info.get("severity"), "info"), "Known vulnerability", name, f.get("matched-at") or f.get("url"),
            " — ".join(filter(None, [text, extracted])), [references] if isinstance(references, str) else references[:3],
            key=(f.get("template-id") or info.get("name"), place(f.get("matched-at") or f.get("url"))), fix=info.get("remediation"))

    services = {}
    for cve in _list(host.get("cves")):
        services.setdefault((cve.get("service") or "", cve.get("confirmed") is not False), []).append(cve)
    for (service, confirmed), cves in services.items():
        worst = max(cves, key=lambda cve: cvss(cve) or 0)
        first = min(cves, key=danger)
        exploited = sum(bool(cve.get("exploited_in_wild")) for cve in cves)
        urgent = confirmed and (exploited > 0 or (epss(first) or 0) >= LIKELY)
        name = service or "the detected software"
        plural = "vulnerability" if len(cves) == 1 else "vulnerabilities"
        severity = severity_from_cvss(cvss(worst))
        if not confirmed and severity in ("critical", "high"):
            severity = "medium"  # the version is unknown, so it may not be affected
        if urgent and severity in ("medium", "low", "info"):
            severity = "high"  # attackers do not read the score
        risk = attack_risk(first)
        add(severity, "Vulnerable software", f"{len(cves)} known {plural} in {name}", "",
            f"First to fix: {first.get('id')}, CVSS {cvss(first) or 'unknown'}{f', {risk}' if risk else ''}."
            + (f" Highest score: {worst.get('id')}, CVSS {cvss(worst)}." if (cvss(worst) or 0) > (cvss(first) or 0) else "")
            + (f" {exploited} used in real attacks." if exploited > 1 else "")
            + ("" if confirmed else " The version is unknown, so this host may not be affected."), confirmed=confirmed,
            key=(name, "" if confirmed else "version unknown"), service=name, urgent=urgent)

    takeover = _dict(host.get("takeover"))
    if takeover.get("vulnerable"):
        sure = takeover["vulnerable"] is True
        add("high" if sure else "low", "Subdomain takeover", f"Name that points to {takeover.get('service') or 'an outside service'}",
            takeover.get("cname"), takeover.get("evidence"), confirmed=sure, key=(takeover.get("cname"),))

    checks = _dict(host.get("service_checks"))
    for name, check in checks.items():
        check = _dict(check)
        if check.get("warning"):
            severity = {"redis": "critical", "mongodb": "critical", "ssh": "medium"}.get(name, "high")
            add(severity, "Exposed service", check["warning"], name.upper(), check.get("banner"), key=(name,))

    for port in _list(_dict(host.get("nmap_structured")).get("open_ports")):
        if port.get("port") in SENSITIVE_PORTS:
            add("medium", "Sensitive port", f"{SENSITIVE_PORTS[port['port']]} is reachable",
                f"{port['port']}/{port.get('proto') or 'tcp'}", port.get("version_raw") or port.get("product"),
                key=(f"{port['port']}/{port.get('proto') or 'tcp'}",))

    for f in _list(host.get("cloud_buckets")):
        # Before the engine 1.2, names were guessed without any proof that they belong to the target
        used = f.get("source") == "page_reference"
        own = f.get("own", used)
        user, name = f"Used by {f['found_in']}" if f.get("found_in") else "", (place(f.get("url")),)
        if f.get("missing"):
            add("high", "Abandoned storage", f"Storage “{f.get('bucket_name') or '?'}” no longer exists", f.get("url"), user, confirmed=False, key=name)
        elif f.get("public") and (own or used):
            add("high" if own else "medium", "Cloud storage", f"Public storage “{f.get('bucket_name') or '?'}”", f.get("url"),
                user + ("" if own else ". Its name does not tell who owns it."), confirmed=own, key=name)

    for f in _list(host.get("jwt_findings")):
        if f.get("issues"):
            add(_severity(f.get("severity"), "info"), "Token", "Weak session token", f.get("source"), ". ".join(map(str, f["issues"])),
                key=(place(f.get("source")),))
    for f in _list(host.get("js_secrets")):
        internal = f.get("type") == "Internal Endpoint"
        add("info" if internal else "high", "Secret in a script", f.get("type") or "Possible secret", f.get("source"),
            hide(f.get("match")) if not internal else f.get("match"), confirmed=False,
            # Files change names at each build. The secret itself must not be readable here
            key=(f.get("type"), hashlib.sha256(str(f.get("match")).encode()).hexdigest()[:16]))

    dns = _dict(host.get("dns_audit"))
    if _dict(dns.get("zone_transfer")).get("vulnerable"):
        servers = [r.get("nameserver") for r in _list(dns["zone_transfer"].get("axfr_results")) if r.get("vulnerable")]
        add("high", "DNS", "The whole DNS zone can be downloaded", ", ".join(map(str, servers)), key=("zone transfer",))
    for name, check in _dict(dns.get("email_security")).items():
        if _dict(check).get("warning"):
            add("low", "Email spoofing", check["warning"], "", check.get("record"), key=(name,))

    tls = _dict(host.get("tls"))
    if tls_problem(tls):
        add("medium", "Certificate", tls_problem(tls), "", f"Valid until {tls['not_after']}" if tls.get("not_after") else "",
            key=("expired" if tls.get("cert_expired") else "not trusted",))
    for f in _list(host.get("cors_findings")):
        add(_severity(f.get("severity"), "medium"), "CORS", "Other sites can read the answers"
            + (" with the session of the visitor" if f.get("credentials_allowed") else ""), f.get("url"),
            f"Sent origin: {f.get('origin_sent')}. Answer: {f.get('acao')}" if f.get("acao") else "",
            key=(place(f.get("url")),))
    for f in _list(host.get("http_methods")):
        add("medium", "HTTP method", f"{f.get('method') or 'Unusual method'} is accepted", f.get("url"), f.get("warning"),
            confirmed=f.get("detection") == "active probe", key=(f.get("method"), place(f.get("url"))))
    for f in _list(host.get("open_redirects")):
        add("medium", "Open redirect", f"Redirect controlled by “{f.get('parameter') or 'unknown'}”", f.get("url"),
            f.get("redirect_location"), key=(f.get("parameter"), place(f.get("url"))))

    for f in _list(host.get("open_folders")):
        files = [str(name) for name in f.get("files") or []]
        add("medium", "Open folder", "Anyone can list the files of a folder", f.get("url"), ", ".join(files), key=(place(f.get("url")),))

    missing = [h.get("header") for h in _list(_dict(host.get("security_headers")).get("missing"))]
    if missing:
        add("low", "Security header", f"{len(missing)} missing security header{'s' * (len(missing) > 1)}", "", ", ".join(map(str, missing)),
            key=("missing",))
    for f in _list(host.get("cookies")):
        if f.get("missing_flags"):
            add("medium" if _severity(f.get("severity"), "low") == "high" else "low", "Cookie",
                f"Cookie “{f.get('name') or '?'}” without {', '.join(f['missing_flags'])}",
                key=(f.get("name"),))
    plain = [p.get("final_url") for p in _list(host.get("http"))
             if str(p.get("final_url")).startswith("http://") and p.get("status") == 200]
    for url in plain:
        add("low", "No encryption", "Site served without encryption", url, key=(place(url),))

    return sorted(found.values(), key=lambda f: (SEVERITIES.index(f["severity"]), not f.get("urgent")))


def every(report: dict) -> list[dict]:
    """Findings of a whole report, most severe first. Their key also names the host."""
    hosts = _dict(_dict(report).get("subdomains"))
    found = [{**f, "host": name, "key": f"{name} | {f['key']}"}
             for name, host in hosts.items() if isinstance(host, dict) for f in collect(host)]
    return sorted(found, key=lambda f: (SEVERITIES.index(f["severity"]), not f.get("urgent")))


def cves_of(host: dict, finding: dict) -> list:
    """The CVEs behind a "Vulnerable software" finding, the most dangerous first."""
    cves = {cve.get("id"): cve for cve in _list(host.get("cves"))
            if (cve.get("service") or "the detected software") == finding["service"]
            and (cve.get("confirmed") is not False) == finding["confirmed"]}
    return sorted(cves.values(), key=danger)


def hide(secret) -> str:
    """Enough of a secret to find it, not enough to use it."""
    text = str(secret or "")
    return text if len(text) < 9 else f"{text[:6]}…{text[-2:]} ({len(text)} characters)"


def site_map(host: dict) -> list[dict]:
    """Every web address of the host that the scan knows, once: url, status, title, len, type, found, redirects_to."""
    from core.crawler import normalize
    known = {}

    def add(url, found, **details):
        try:
            key = normalize(str(url))
        except ValueError:
            return
        entry = known.setdefault(key, {"url": key, "found": []})
        if found not in entry["found"]:
            entry["found"].append(found)
        for name, value in details.items():
            if value not in (None, "") and name not in entry:
                entry[name] = value

    for page in _list(host.get("pages")) + _list(host.get("web_files")):
        add(page.get("url"), page.get("found") or "link", status=page.get("status"), title=page.get("title"),
            len=page.get("len"), type=page.get("type"), redirects_to=page.get("redirects_to"))
        if page.get("login"):
            add(page.get("url"), "account")
    for page in _list(host.get("httpx")):
        add(page.get("url"), "start", status=page.get("status_code"), title=page.get("title"), len=page.get("content_length"))
    for hit in _list(host.get("dir_bruteforce")):
        if hit.get("url"):
            add(hit["url"], "directory search", status=hit.get("status"), len=hit.get("size"), redirects_to=hit.get("redirect"))
    robots = _dict(host.get("robots_sitemap"))
    for url in robots.get("sitemap_urls") or []:
        add(url, "sitemap")
    for url in robots.get("disallowed_urls") or []:
        add(url, "robots.txt")
    for url in host.get("not_visited") or []:
        add(url, "link")
    return sorted(known.values(), key=lambda entry: entry["url"])


def merged_checks(host: dict) -> list[dict]:
    """Steps of the scan, once each even when they ran on several addresses. The worst state wins."""
    order = ("done", "partial", "skipped", "failed")
    steps = {}
    for check in _list(host.get("checks")):
        name, state = check.get("name"), check.get("state")
        if state not in order:
            continue
        step = steps.setdefault(name, {"name": name, "state": state, "seconds": 0, "reason": check.get("reason")})
        step["seconds"] = round(step["seconds"] + (check.get("seconds") or 0), 1)
        if order.index(state) > order.index(step["state"]):
            step.update(state=state, reason=check.get("reason"))
    return list(steps.values())


def date_text(value) -> str:
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return str(value or "Unknown date")
    return f"{moment.day} {moment:%B %Y, %H:%M}"
