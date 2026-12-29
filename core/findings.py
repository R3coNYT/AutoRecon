"""One list of findings from everything a scan checks, with what each one means and how to fix it."""
from datetime import datetime

SEVERITIES = ("critical", "high", "medium", "low", "info")

# Category: (what it means, how to fix it)
ADVICE = {
    "SQL injection": (
        "A visitor can change the queries sent to the database, and so read or alter its content.",
        "Use prepared statements for every query, and give the database account of the site only the rights it needs."),
    "XSS": (
        "Text from the address or a form comes back unchanged in the page. A crafted link could run code in the browser of a visitor.",
        "Escape everything that comes from the visitor when it is written in a page, and add a Content-Security-Policy."),
    "DOM XSS": (
        "A script of the page runs text taken from the address. A crafted link can run code in the browser of a visitor.",
        "Do not pass the address to innerHTML, eval or document.write. Use textContent, and add a Content-Security-Policy."),
    "Known vulnerability": (
        "nuclei recognised a known weakness or exposure at this address.",
        "Update the software concerned, or remove what should not be reachable. The references give the details."),
    "Vulnerable software": (
        "Published vulnerabilities match the software detected on this host.",
        "Install the latest version of this software, then scan again."),
    "Subdomain takeover": (
        "This name points to an outside service. If the account there is gone, someone else can claim it and publish under this name.",
        "Remove the DNS record, or claim the resource again at the provider."),
    "Exposed service": (
        "A service answers people it should not answer.",
        "Require authentication, and only allow the addresses that need this service through the firewall."),
    "Sensitive port": (
        "An administration, file or database service can be reached from where the scan ran.",
        "Close this port on the firewall, or only allow the addresses that need it, for example through a VPN."),
    "Cloud storage": (
        "Anyone can list or read this storage space.",
        "Make the storage private, then check what it held and who read it."),
    "Abandoned storage": (
        "The site still points to a storage space that no longer exists. Someone else can create it and serve their own files.",
        "Create the storage space again under your account, or remove every reference to it."),
    "Token": (
        "A session token (JWT) has weak protection.",
        "Sign tokens with a long random secret or a key pair, give them a short life, and keep private data out of them."),
    "Secret in a script": (
        "A script sent to every visitor contains what looks like a key or a password.",
        "Check whether it is a real secret. If so, revoke it, create another one, and keep it on the server."),
    "DNS": (
        "The DNS server gives away more than it should.",
        "Only allow zone transfers to your own secondary servers."),
    "Email spoofing": (
        "Other people can send emails that seem to come from this domain.",
        "Publish SPF, DKIM and DMARC records, then move the DMARC policy to quarantine or reject."),
    "CORS": (
        "Other websites can read the answers of this site through the browser of a visitor.",
        "Answer with an explicit list of trusted origins, and never reflect the origin received."),
    "HTTP method": (
        "The server accepts requests that are rarely needed and can change files or expose headers.",
        "Turn off PUT, DELETE, TRACE and similar methods where the application does not use them."),
    "Open redirect": (
        "A link to this site can send visitors to any other site, which helps phishing.",
        "Only redirect to a list of known addresses, or to paths of the same site."),
    "Certificate": (
        "Browsers show a warning, and visitors cannot tell this server from an impostor.",
        "Install a valid certificate for this name, with its full chain, and renew it automatically."),
    "Security header": (
        "The browser is not told to turn on protections against common attacks.",
        "Add the missing headers in the configuration of the web server."),
    "Cookie": (
        "This cookie lacks protections against theft or misuse.",
        "Set HttpOnly, Secure and SameSite on every session cookie."),
    "No encryption": (
        "The site answers over plain HTTP. What visitors send can be read or changed on the way.",
        "Redirect every address to HTTPS, then add Strict-Transport-Security."),
}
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


def collect(host: dict) -> list[dict]:
    """
    Findings of a host, most severe first: severity, category, title, where, evidence, links, confirmed.
    `where` is empty when the finding is about the host itself.
    """
    found = []

    def add(severity, category, title, where="", evidence="", links=(), confirmed=True):
        found.append({"severity": severity, "category": category, "title": str(title), "where": str(where or ""),
                      "evidence": str(evidence or ""), "links": [str(link) for link in links], "confirmed": confirmed})

    for f in _list(host.get("sqli_findings")):
        details = [f.get("technique"), f.get("evidence"), f.get("db_type") and f"Database: {f['db_type']}"]
        add("critical", "SQL injection", f"SQL injection in “{f.get('parameter') or 'unknown'}” ({f.get('method') or 'GET'})",
            f.get("url"), ". ".join(filter(None, details)))
    for f in _list(host.get("xss_findings")):
        add("high", "XSS", f"Reflected text in “{f.get('parameter') or 'unknown'}” ({f.get('method') or 'GET'})", f.get("url"),
            f.get("payload"), confirmed=False)
    for f in _list(host.get("dom_xss")):
        add("high", "DOM XSS", f"Code run by the page ({f.get('context') or 'unknown source'})", f.get("url"), f.get("payload"))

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
            " — ".join(filter(None, [text, extracted])), [references] if isinstance(references, str) else references[:3])

    services = {}
    for cve in _list(host.get("cves")):
        services.setdefault((cve.get("service") or "", cve.get("confirmed") is not False), []).append(cve)
    for (service, confirmed), cves in services.items():
        worst = max(cves, key=lambda cve: cvss(cve) or 0)
        exploited = sum(bool(cve.get("exploited_in_wild")) for cve in cves)
        name = service or "the detected software"
        plural = "vulnerability" if len(cves) == 1 else "vulnerabilities"
        severity = severity_from_cvss(cvss(worst))
        if not confirmed and severity in ("critical", "high"):
            severity = "medium"  # the version is unknown, so it may not be affected
        add(severity, "Vulnerable software", f"{len(cves)} known {plural} in {name}", "",
            f"Worst: {worst.get('id')}, CVSS {cvss(worst) or 'unknown'}."
            + (f" {exploited} used in real attacks." if exploited else "")
            + ("" if confirmed else " The version is unknown, so this host may not be affected."), confirmed=confirmed)

    takeover = _dict(host.get("takeover"))
    if takeover.get("vulnerable"):
        sure = takeover["vulnerable"] is True
        add("high" if sure else "low", "Subdomain takeover", f"Name that points to {takeover.get('service') or 'an outside service'}",
            takeover.get("cname"), takeover.get("evidence"), confirmed=sure)

    checks = _dict(host.get("service_checks"))
    for name, check in checks.items():
        check = _dict(check)
        if check.get("warning"):
            severity = {"redis": "critical", "mongodb": "critical", "ssh": "medium"}.get(name, "high")
            add(severity, "Exposed service", check["warning"], name.upper(), check.get("banner"))

    for port in _list(_dict(host.get("nmap_structured")).get("open_ports")):
        if port.get("port") in SENSITIVE_PORTS:
            add("medium", "Sensitive port", f"{SENSITIVE_PORTS[port['port']]} is reachable",
                f"{port['port']}/{port.get('proto') or 'tcp'}", port.get("version_raw") or port.get("product"))

    for f in _list(host.get("cloud_buckets")):
        # Before the engine 1.2, names were guessed without any proof that they belong to the target
        used = f.get("source") == "page_reference"
        own = f.get("own", used)
        place = f"Used by {f['found_in']}" if f.get("found_in") else ""
        if f.get("missing"):
            add("high", "Abandoned storage", f"Storage “{f.get('bucket_name') or '?'}” no longer exists", f.get("url"), place, confirmed=False)
        elif f.get("public") and (own or used):
            add("high" if own else "medium", "Cloud storage", f"Public storage “{f.get('bucket_name') or '?'}”", f.get("url"),
                place + ("" if own else ". Its name does not tell who owns it."), confirmed=own)

    for f in _list(host.get("jwt_findings")):
        if f.get("issues"):
            add(_severity(f.get("severity"), "info"), "Token", "Weak session token", f.get("source"), ". ".join(map(str, f["issues"])))
    for f in _list(host.get("js_secrets")):
        internal = f.get("type") == "Internal Endpoint"
        add("info" if internal else "high", "Secret in a script", f.get("type") or "Possible secret", f.get("source"),
            hide(f.get("match")) if not internal else f.get("match"), confirmed=False)

    dns = _dict(host.get("dns_audit"))
    if _dict(dns.get("zone_transfer")).get("vulnerable"):
        servers = [r.get("nameserver") for r in _list(dns["zone_transfer"].get("axfr_results")) if r.get("vulnerable")]
        add("high", "DNS", "The whole DNS zone can be downloaded", ", ".join(map(str, servers)))
    for name, check in _dict(dns.get("email_security")).items():
        if _dict(check).get("warning"):
            add("low", "Email spoofing", check["warning"], "", check.get("record"))

    tls = _dict(host.get("tls"))
    if tls_problem(tls):
        add("medium", "Certificate", tls_problem(tls), "", f"Valid until {tls['not_after']}" if tls.get("not_after") else "")
    for f in _list(host.get("cors_findings")):
        add(_severity(f.get("severity"), "medium"), "CORS", "Other sites can read the answers"
            + (" with the session of the visitor" if f.get("credentials_allowed") else ""), f.get("url"),
            f"Sent origin: {f.get('origin_sent')}. Answer: {f.get('acao')}" if f.get("acao") else "")
    for f in _list(host.get("http_methods")):
        add("medium", "HTTP method", f"{f.get('method') or 'Unusual method'} is accepted", f.get("url"), f.get("warning"),
            confirmed=f.get("detection") == "active probe")
    for f in _list(host.get("open_redirects")):
        add("medium", "Open redirect", f"Redirect controlled by “{f.get('parameter') or 'unknown'}”", f.get("url"),
            f.get("redirect_location"))

    missing = [h.get("header") for h in _list(_dict(host.get("security_headers")).get("missing"))]
    if missing:
        add("low", "Security header", f"{len(missing)} missing security header{'s' * (len(missing) > 1)}", "", ", ".join(map(str, missing)))
    for f in _list(host.get("cookies")):
        if f.get("missing_flags"):
            add("medium" if _severity(f.get("severity"), "low") == "high" else "low", "Cookie",
                f"Cookie “{f.get('name') or '?'}” without {', '.join(f['missing_flags'])}")
    plain = [p.get("final_url") for p in _list(host.get("http"))
             if str(p.get("final_url")).startswith("http://") and p.get("status") == 200]
    for url in plain:
        add("low", "No encryption", "Site served without encryption", url)

    unique = {(f["category"], f["title"], f["where"], f["evidence"]): f for f in found}
    return sorted(unique.values(), key=lambda f: SEVERITIES.index(f["severity"]))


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
