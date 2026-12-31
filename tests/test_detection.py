"""What the web checks see on sites made of scripts, what they must not report, and how the detection is measured."""
import http.server
import importlib.util
import subprocess
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import requests

from core import dir_bruteforce, epss, findings, http_methods, js_secrets, open_folders, open_redirect, script_links, site_watch, sqli_scan
from core.login import Account, signed_in
from core.proc import Result
from core.risk_score import compute_risk_score
from core.scope import EMPTY, Scope

HOME = '<title>Shop</title><div id="app"></div><script src="/main.js"></script>'
SCRIPT = """
import{a}from"./chunk.js";const api="/api/users";fetch(`${this.host}/search?q=${t}&page=2`);fetch("/api/private");fetch("/search?q=5&page=7");
go("/#/basket");link("/basket");link("/register");link("/api/users/delete");open("/terms");link("/go?to=https://partner.example/shop");
load(`/items/${id}`);img("/logo.png");other("//cdn.example/x");
route.snapshot.queryParams.q;route.snapshot.queryParams.q;params.queryParamMap.get("id");x.queryParams.subscribe(f);
"""
LISTING = '<title>listing directory /files</title><a href="/files/.." title="..">..</a><a href="/files/a.kdbx" title="a.kdbx">a.kdbx</a>'


@pytest.fixture
def site():
    """A site made of scripts: the server gives its home page for every address that it does not know, whatever the method."""
    asked = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def answer(self):
            path, query = urlsplit(self.path).path, parse_qs(urlsplit(self.path).query)
            asked.append((self.command, self.path))
            kind, status, body, more = "text/html", 200, HOME, {}
            if path == "/main.js":
                kind, body = "text/javascript", SCRIPT
            elif path in ("/api/users", "/search"):
                kind, body = "application/json", "[]"
            elif path == "/api/private":
                signed = self.headers.get("Authorization") == "Bearer Example-1"
                kind, status, body = "application/json", 200 if signed else 401, "{}"
            elif path == "/terms":
                body = "<title>Terms</title>"
            elif path == "/files":
                body = LISTING
            elif path == "/go":
                to = query.get("to", [""])[0]
                allowed = "https://partner.example/shop" in to
                status, more = (302, {"Location": to}) if allowed else (406, {})
            self.send_response(status)
            for name, value in {"Content-Type": kind, "Content-Length": str(len(body)), **more}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body.encode())

        do_GET = do_PUT = do_TRACE = answer

        def do_OPTIONS(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.asked = asked
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.url = f"http://127.0.0.1:{server.server_port}"
    yield server
    server.shutdown()


# ── Addresses in scripts ──────────────────────────────────────────────────────

def test_the_scripts_say_which_addresses_and_parameters_exist():
    scripts = {"main.js": SCRIPT}
    assert script_links.addresses(scripts) == [
        "/api/users", "/search?q=1&page=2", "/api/private", "/search?q=5&page=7", "/basket", "/register", "/api/users/delete", "/terms", "/go?to=https://partner.example/shop"]
    assert script_links.parameters(scripts) == ["q", "id"]


def test_the_addresses_of_the_scripts_are_read_but_never_those_that_do_something(site):
    scripts = js_secrets.load_scripts([{"url": f"{site.url}/", "html": HOME}])
    found = script_links.explore(f"{site.url}/", scripts, 5, skip=lambda url: False)
    short = lambda entries: [entry["url"].removeprefix(site.url) for entry in entries]
    assert short(found["files"]) == ["/api/users", "/search?q=1&page=2", "/search?q=5&page=7", "/go?to=https://partner.example/shop"]
    assert [(page["url"].removeprefix(site.url), page["title"], page["found"]) for page in found["pages"]] == [("/terms", "Terms", "script")]
    # The same parameters twice are only worth one test
    assert short(found["targets"]) == ["/search?q=1&page=2", "/go?to=https://partner.example/shop"]
    # The home page comes back for /basket: only the scripts know this screen
    assert [route.removeprefix(site.url) for route in found["routes"]] == ["/#/?q=1&id=1", "/#/basket?q=1&id=1"]
    paths = [path for _, path in site.asked]
    assert "/register" not in paths and "/api/users/delete" not in paths
    site.asked.clear()
    script_links.explore(f"{site.url}/", scripts, 5, skip=lambda url: "/api/" in url)
    assert not [path for _, path in site.asked if path.startswith("/api/")]


def test_an_account_sees_the_addresses_that_refuse_the_others(site):
    account = Account({"url": f"{site.url}/", "login": "demo", "kind": "token", "password": "Example-1"})
    assert account.sign_in(5) and account.doubt  # the home page is the same for all
    scripts = js_secrets.load_scripts([{"url": f"{site.url}/", "html": HOME}])
    known = {f"{site.url}/api/users"}
    with Scope({**EMPTY, "targets": [site.url]}).enforced(), signed_in(account):
        found = script_links.explore(f"{site.url}/", scripts, 5, known=known)
    assert f"{site.url}/api/private" in [file["url"] for file in found["files"]]
    assert f"{site.url}/api/users" not in [file["url"] for file in found["files"]]


# ── Other web checks ──────────────────────────────────────────────────────────

def test_a_redirect_that_only_looks_for_its_own_link_is_open(site):
    allowed = f"{site.url}/go?to=https://partner.example/shop"
    found = open_redirect.scan_open_redirects([{"url": allowed}], timeout=5)
    assert [f["parameter"] for f in found] == ["to"] and found[0]["redirect_location"].startswith("https://evil-recon-probe.com/")
    # The name of the probe inside the address of the partner proves nothing
    assert open_redirect.scan_open_redirects([{"url": f"{site.url}/search?q=1"}], timeout=5) == []


def test_the_usual_page_does_not_mean_that_a_method_works(site):
    assert http_methods.test_http_methods(f"{site.url}/", 5)["findings"] == []


def test_folders_listed_to_anyone(site):
    found = open_folders.find_open_folders([{"url": f"{site.url}/", "html": HOME}], [f"{site.url}/files", f"{site.url}/basket"], 5)
    assert found == [{"url": f"{site.url}/files", "files": ["a.kdbx"]}]
    host = {"open_folders": found}
    [finding] = [f for f in findings.every({"subdomains": {"acme.example": host}}) if f["category"] == "Open folder"]
    assert finding["evidence"] == "a.kdbx" and finding["severity"] == "medium"
    assert open_folders.is_listing("<h1>Index of /backup</h1>") and not open_folders.is_listing("<h1>Index of our prices</h1>")


def test_public_identifiers_are_not_secrets():
    script = f'clientId:"123456-{"a" * 32}.apps.googleusercontent.com"'
    assert js_secrets.scan_js_secrets({"main.js": script}) == []


def test_folders_are_searched_even_when_unknown_addresses_give_the_home_page(monkeypatch):
    usual = "the server returns a status code that matches the provided options for non existing urls. http://x/1 => 200 (Length: 9984). Please"
    calls, problems = [], []

    def run(cmd, timeout):
        calls.append(cmd)
        return Result("", usual, 1) if len(calls) == 1 else Result(output, "", 0)

    monkeypatch.setattr(dir_bruteforce, "run_tool", run)
    monkeypatch.setattr(dir_bruteforce.shutil, "which", lambda name: name)
    output = "admin (Status: 200) [Size: 12]\n"
    assert [f["path"] for f in dir_bruteforce.run_dir_bruteforce("http://x", problem=problems.append)] == ["/admin"]
    assert calls[1][-2:] == ["--exclude-length", "9984"] and not problems
    calls.clear()
    output = "".join(f"p{i} (Status: 200) [Size: 9{i}]\n" for i in range(600))  # the page contains the address
    assert dir_bruteforce.run_dir_bruteforce("http://x", problem=problems.append) == [] and len(problems) == 1


def test_the_parameters_of_a_page_are_tested_in_full_once(monkeypatch, tmp_path):
    calls, problems = [], []

    def run(cmd, **_):
        calls.append(cmd)
        if "slow" in cmd[cmd.index("-u") + 1]:
            raise subprocess.TimeoutExpired(cmd, 1)
        return subprocess.CompletedProcess(cmd, 0, "Parameter: q (GET)\n    Type: error-based\n    Title: SQLite\n", "")

    monkeypatch.setattr(sqli_scan, "_find_sqlmap", lambda: "sqlmap")
    monkeypatch.setattr(sqli_scan.subprocess, "run", run)
    pages = [{"url": "http://x/", "html": "<p>Nothing to test</p>"}, {"url": "http://x/form", "html": "<FORM>"},
             {"url": "http://x/a?q=1", "html": ""}, {"url": "http://x/a?q=2", "html": ""}, {"url": "http://x/slow?q=1", "html": ""}]
    found = sqli_scan.scan_sqli(pages, tmp_path, problem=problems.append)
    tested = [(cmd[cmd.index("-u") + 1], "--smart" in cmd, "--forms" in cmd) for cmd in calls]
    assert tested == [("http://x/form", False, True), ("http://x/a?q=1", False, False), ("http://x/a?q=2", True, False), ("http://x/slow?q=1", False, False)]
    assert len(found) == 3 and len(problems) == 1
    calls.clear()
    sqli_scan.scan_sqli(pages, tmp_path, gentle=True)
    assert all("--smart" in cmd for cmd in calls)


# ── A site that falls ─────────────────────────────────────────────────────────

def test_a_site_that_falls_puts_only_its_checks_in_doubt(monkeypatch):
    up = [True]
    monkeypatch.setattr(site_watch, "EVERY", 0.01)
    monkeypatch.setattr(site_watch, "PATIENCE", 0)
    monkeypatch.setattr(site_watch, "answers", lambda url, timeout: up[0])
    checks = [{"name": "Nmap", "state": "done"}]
    states = lambda: [check["state"] for check in checks]
    with site_watch.SiteWatch("http://x", 1, checks) as watch:
        checks.append({"name": "Nuclei", "state": "done"})
        watch.settle()
        assert states() == ["done", "done"]
        # It falls, then starts again before the end of the check
        checks += [{"name": "XSS scan", "state": "done"}, {"name": "DOM XSS", "state": "skipped", "reason": "No tool"}]
        up[0] = False
        assert watch._fell.wait(5)
        up[0] = True
        watch.settle()
        assert states() == ["done", "done", "partial", "skipped"] and checks[2]["reason"] == site_watch.REASON
        checks.append({"name": "CORS check", "state": "done"})
        watch.settle()
        assert states()[-1] == "done"
        checks.append({"name": "Cookies", "state": "done"})
        up[0] = False
        watch.settle()
        assert states()[-1] == "partial"
    with site_watch.SiteWatch(None, 1, checks) as nothing:
        nothing.settle()


def test_a_real_site_answers(site):
    assert site_watch.answers(site.url, 2) and not site_watch.answers("http://127.0.0.1:1", 1)


# ── Risk of attack ────────────────────────────────────────────────────────────

class Answer:
    def __init__(self, rows):
        self.rows = rows

    def raise_for_status(self):
        pass

    def json(self):
        return {"data": self.rows}


def test_scores_are_asked_once_and_by_groups(monkeypatch):
    asked = []

    def get(url, params, **_):
        ids = params["cve"].split(",")
        asked.append(len(ids))
        return Answer([{"cve": cve, "epss": "0.5"} for cve in ids if cve != "CVE-2024-0001"])

    monkeypatch.setattr(epss, "_known", {})
    monkeypatch.setattr(epss.requests, "get", get)
    ids = [f"CVE-2024-{i:04}" for i in range(1, 151)]
    scores = epss.lookup([*ids, ids[0], "not a cve", None])
    assert len(scores) == 149 and "CVE-2024-0001" not in scores and asked == [100, 50]
    epss.lookup(ids)
    assert asked == [100, 50]


def test_without_the_service_the_scan_goes_on(monkeypatch):
    def get(*_, **__):
        raise requests.ConnectionError

    problems, cves = [], [{"id": "CVE-2024-0002"}]
    monkeypatch.setattr(epss, "_known", {})
    monkeypatch.setattr(epss.requests, "get", get)
    epss.add_scores(cves, problems.append)
    assert "epss" not in cves[0] and len(problems) == 1


def test_the_cves_used_in_attacks_come_first():
    cves = [{"id": "severe", "cvss_score": 9.8, "epss": 0.001}, {"id": "likely", "cvss_score": 6.0, "epss": 0.7},
            {"id": "used", "cvss_score": 5.0, "exploited_in_wild": True}, {"id": "old report", "cvss_score": 9.9}]
    assert [cve["id"] for cve in sorted(cves, key=findings.danger)] == ["used", "likely", "old report", "severe"]
    assert findings.attack_risk(cves[1]) == "70% risk of attack within 30 days" and findings.attack_risk(cves[3]) == ""
    calm, attacked = ({"cves": [{"id": "CVE-2024-0003", "cvss_score": 6.0, "epss": value}]} for value in (0.01, 0.8))
    assert compute_risk_score(attacked)["score"] > compute_risk_score(calm)["score"]


# ── The measure ───────────────────────────────────────────────────────────────

def test_the_measure_tells_found_missed_wrong_and_unknown():
    spec = importlib.util.spec_from_file_location("measure", Path(__file__).parent / "detection" / "measure.py")
    measure = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(measure)
    known = {"name": "Demo", "about": "https://example.com", "version": "1", "outside": "Logic", "problems": [
        {"name": "Folder", "categories": ["Open folder"], "text": "/files"},
        {"name": "Redirect", "categories": ["Open redirect"], "missed": "Not | tried"}],
        "mistakes": [{"categories": ["CORS"], "why": "Public on purpose"}]}
    host = {"open_folders": [{"url": "http://x/files", "files": []}, {"url": "http://x/other", "files": []}],
            "cors_findings": [{"url": "http://x/", "severity": "HIGH", "warning": "Any origin"}],
            "checks": [{"name": "Nuclei", "state": "partial", "reason": "Stopped"}]}
    report = {"subdomains": {"x": host}}
    result = measure.compare(report, known)
    assert ([p["name"] for p in result["found"]], [p["name"] for p in result["missed"]]) == (["Folder"], ["Redirect"])
    assert [f["category"] for f in result["wrong"]] == ["CORS"] and [f["where"] for f in result["unknown"]] == ["http://x/other"]
    text = measure.to_text(result, known, report)
    assert "**1 of 2**" in text and "Not \\| tried" in text and "Nuclei (Stopped)" in text
