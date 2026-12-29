"""Tools that explore a website: what is called, and what is understood from their answers."""
import http.server
import json
import sys
import threading

import pytest

from core import dir_bruteforce, nuclei_scan, param_discovery, risk_score, screenshot
from core.crawler import crawl_site, normalize
from core.proc import Result, run_tool
from core.robots_sitemap import get_seed_urls

PAGES = {
    "/": '<title>Home</title><a href="/about#team">a</a><a href="/doc.pdf">d</a><a href="/away">w</a><a href="http://other.example/">o</a>'
         '<a href="mailto:a@b.example">m</a><a href="http://[bad">b</a>',
    "/about": '<title>About \n us</title><a href="/">h</a><a href="/deep">d</a>',
    "/deep": '<a href="/deeper">x</a>', "/deeper": "", "/hidden": "<title>Hidden</title>", "/admin": "<title>Admin</title>",
}


@pytest.fixture
def site():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            base = f"http://127.0.0.1:{self.server.server_port}"
            kind, status, body = "text/html", 200, PAGES.get(self.path)
            if self.path == "/doc.pdf":
                kind, body = "application/pdf", "%PDF"
            elif self.path == "/robots.txt":
                kind, body = "text/plain", f"User-agent: *\nDisallow: /admin\nDisallow: /*.bak$\nSitemap: {base}/map.xml"
            elif self.path == "/map.xml":
                kind, body = "text/xml", f"<urlset><loc>{base}/hidden</loc><loc>{base}/hidden</loc></urlset>"
            elif self.path == "/away":
                status, body = 302, ""
            elif body is None:
                status, body = 404, "no"
            data = body.encode()
            self.send_response(status)
            if status == 302:
                self.send_header("Location", f"http://localhost:{self.server.server_port}/about")
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_every_page_is_found_once_with_its_origin(site):
    robots = get_seed_urls(site)
    assert robots["sitemap_urls"] == [f"{site}/hidden"] and robots["disallowed_urls"] == [f"{site}/admin"]
    seeds = {url: "sitemap" if url in robots["sitemap_urls"] else "robots.txt" for url in robots["seed_urls"]}
    found = crawl_site(site, 2, 50, 5, seeds=seeds)
    pages = {p["url"].removeprefix(site): p for p in found["pages"]}
    assert sorted(pages) == ["/", "/about", "/admin", "/deep", "/hidden"] and len(found["pages"]) == 5
    assert (pages["/about"]["title"], pages["/about"]["found"], pages["/about"]["from"]) == ("About us", "link", f"{site}/")
    assert (pages["/hidden"]["found"], pages["/admin"]["found"]) == ("sitemap", "robots.txt")
    files = {f["url"].removeprefix(site): f for f in found["files"]}
    assert files["/doc.pdf"]["type"] == "application/pdf"
    assert "localhost" in files["/away"]["redirects_to"] and files["/away"]["status"] == 302  # another site: not visited
    assert found["not_visited"] == [f"{site}/deeper"]


def test_the_limit_of_pages_leaves_the_others_listed(site):
    found = crawl_site(site, 2, 1, 5)
    assert len(found["pages"]) == 1 and f"{site}/about" in found["not_visited"]


@pytest.mark.parametrize("url, expected", [
    ("HTTPS://A.example:443", "https://a.example/"), ("http://a.example:8080/x#y", "http://a.example:8080/x"),
    ("http://[::1]:80/?q=1", "http://[::1]/?q=1")])
def test_one_way_to_write_an_address(url, expected):
    assert normalize(url) == expected


def test_tools_keep_what_they_wrote_before_being_stopped():
    result = run_tool([sys.executable, "-c", "import time; print('é', flush=True); time.sleep(60)"], 3)
    assert result.timed_out and result.stdout.strip()
    result = run_tool([sys.executable, "-c", "import sys; print(input()); sys.exit('broken')"], 20, "hello")
    assert (result.stdout.strip(), result.code, result.last_error()) == ("hello", 1, "broken")


@pytest.fixture
def answers(monkeypatch):
    """Replace the tools with a given answer, and record how they are called."""
    calls, reasons = [], []

    def use(module, stdout="", stderr="", code=0, write=None):
        def run(cmd, timeout, input=None):
            calls.append(cmd)
            if write:
                write(cmd)
            return Result(stdout, stderr, code)
        monkeypatch.setattr(module, "run_tool", run)
    monkeypatch.setattr("shutil.which", lambda name: name if name != "ffuf" else None)
    use.calls, use.reasons, use.problem = calls, reasons, reasons.append
    return use


def test_gobuster(answers):
    answers(dir_bruteforce, "admin                (Status: 301) [Size: 5] [--> /admin/]\n/login (Status: 200) [Size: 7]\r\nnoise\n", code=None)
    hits = dir_bruteforce.run_dir_bruteforce("https://a.example:443", problem=answers.problem)
    assert hits == [
        {"path": "/admin", "url": "https://a.example/admin", "status": 301, "size": 5, "redirect": "/admin/"},
        {"path": "/login", "url": "https://a.example/login", "status": 200, "size": 7, "redirect": None}]
    assert answers.reasons == ["Stopped after 120 s: the end of the list was not tried"]


def test_ffuf():
    line = json.dumps({"url": "https://a.example/x", "status": 403, "length": 9, "redirectlocation": ""})
    assert dir_bruteforce._parse_ffuf(line + "\nbad\n", "") == [{"path": "/x", "url": "https://a.example/x", "status": 403, "size": 9, "redirect": None}]


def test_nuclei(answers, tmp_path):
    answers(nuclei_scan, '{"template-id": "a", "info": {"severity": "high"}}\nnot json\n')
    assert [v["template-id"] for v in nuclei_scan.run_nuclei(["https://a.example"], tmp_path, "a", problem=answers.problem)] == ["a"]
    assert "-jsonl" in answers.calls[0] and "-json" not in answers.calls[0]
    assert answers.reasons == [] and (tmp_path / "nuclei_a.json").exists()
    answers(nuclei_scan, stderr="flag provided but not defined: -x", code=2)
    assert nuclei_scan.run_nuclei(["x"], problem=answers.problem) == []
    assert answers.reasons == ["flag provided but not defined: -x"]


def test_nuclei_gets_more_time_for_more_addresses_or_a_lower_speed(monkeypatch):
    seen = []
    monkeypatch.setattr(nuclei_scan, "NUCLEI_TIMEOUT", 0)
    monkeypatch.setattr(nuclei_scan, "run_tool", lambda cmd, timeout, targets: seen.append(timeout) or Result("", "", 0))
    two, slow = ["http://a.example", "https://a.example"], ["-rate-limit", "30"]
    nuclei_scan.run_nuclei(two[:1])
    nuclei_scan.run_nuclei(two)
    nuclei_scan.run_nuclei(two, limits=slow)
    nuclei_scan.run_nuclei(two * 9, limits=slow)
    monkeypatch.setattr(nuclei_scan, "NUCLEI_TIMEOUT", 60)
    nuclei_scan.run_nuclei(two, limits=slow)
    assert [seconds // 60 for seconds in seen] == [15, 30, 90, 180, 1]


def test_screenshots(answers, tmp_path):
    def write(cmd):
        folder = tmp_path / "screenshots" / "a"
        (folder / "one.jpeg").write_bytes(b"x")
        entries = [{"url": "https://a.example", "title": "A", "response_code": 200, "file_name": "one.jpeg"},
                   {"url": "https://a.example:8443", "failed": True, "file_name": ""}]
        (folder / "captures.jsonl").write_text("\n".join(map(json.dumps, entries)), encoding="utf-8")
    answers(screenshot, write=write)
    shots = screenshot.run_screenshots(["https://a.example", "https://a.example:8443"], tmp_path, "a", problem=answers.problem)
    assert shots == [{"url": "https://a.example", "title": "A", "status": 200, "screenshot_path": "screenshots/a/one.jpeg"}]
    assert answers.calls[0][:3] == ["gowitness", "scan", "file"] and answers.reasons == ["1 of 2 pages could not be captured"]


def test_arjun(answers):
    def write(cmd):
        with open(cmd[cmd.index("-oJ") + 1], "w", encoding="utf-8") as file:
            json.dump({"https://a.example/": {"method": "GET", "params": ["debug"], "headers": {}}}, file)
    answers(param_discovery, write=write)
    assert param_discovery.run_param_discovery(["https://a.example/"]) == [
        {"url": "https://a.example/", "method": "GET", "parameters": ["debug"]}]


def test_nmap_xml_completes_the_text(tmp_path):
    from core.nmap_xml_parser import add_xml_details
    xml = tmp_path / "a.xml"
    xml.write_text('<nmaprun><host><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" '
                   'version="2.4.49" ostype="Linux"/><script id="http-title" output="Home"/></port></ports></host></nmaprun>', encoding="utf-8")
    found = {"open_ports": [{"port": 80, "proto": "tcp", "product": "Apache httpd 2.4.49", "version": None}]}
    add_xml_details(found, xml)
    assert found["open_ports"] == [{"port": 80, "proto": "tcp", "product": "Apache httpd", "version": "2.4.49", "os": "Linux",
                                    "scripts": [{"name": "http-title", "output": "Home"}]}]


def test_a_full_port_scan_gets_a_long_timeout(tmp_path, monkeypatch):
    from core import nmap_scan
    seen = []

    def fake(cmd, **kwargs):
        seen.append(kwargs["timeout"])
        return b"Nmap done: 1 IP address (1 host up)"

    monkeypatch.setattr(nmap_scan.subprocess, "check_output", fake)
    # A short quick-scan timeout must not shrink a full scan
    nmap_scan.nmap_service_scan("10.0.0.1", tmp_path, mode="full", timeout=10)
    nmap_scan.nmap_service_scan("10.0.0.1", tmp_path, mode="top200", timeout=10)
    nmap_scan.nmap_service_scan("10.0.0.1", tmp_path, mode="full", timeout=10, timeout_full=50)
    assert seen == [nmap_scan.FULL_SCAN_TIMEOUT, 10, 50]


def test_injections_count_in_the_risk():
    assert risk_score.compute_risk_score({})["score"] == 0  # no DNS audit: nothing to say about SPF
    assert risk_score.compute_risk_score({"sqli_findings": [{}]})["level"] == "HIGH"
    assert risk_score.compute_risk_score({"nuclei": [{"info": {"severity": "critical"}}]})["level"] == "MEDIUM"
