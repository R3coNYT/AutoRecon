"""The scope of a target: how it is written, saved, and obeyed by a scan. Accounts and addresses here are invented."""
import http.server
import json
import threading
from urllib.parse import parse_qs

import pytest
import requests

import core.orchestrator as orchestrator
import main
from core import crawler, form_analyzer, js_secrets, login, scope as scopes, xss_scan
from core.nuclei_scan import limits_of
from core.scope import Entry, OutOfScope, Scope
from test_cli import audit

BRIEF = """Cible
https://app.example.com<br/>https://app.example.com/b/shop<br/>https://app.example.com/dev/sms # VOUS POUVEZ TESTER AVEC LES CREDS login : demo / MDP : Example-1
VPS : 192.0.2.10

Techno
Debian 13, Docker, Flask (gunicorn, gevent), PostgreSQL 16.2

Hors périmètre
https://example.com/<br/>https://status.example.com/<br/>OVH, Sentry, GitHub

Interdit
D.o. S, test de charge, fuz en masse
Commande web avec une adresse e-mail qui n'est pas la tienne
"""


def make(**data):
    return Scope(scopes.clean({**scopes.EMPTY, **data}))


# ── Text ──────────────────────────────────────────────────────────────────────

def test_a_brief_is_understood():
    scope = scopes.parse(BRIEF)
    assert scope["targets"] == ["https://app.example.com", "https://app.example.com/b/shop", "https://app.example.com/dev/sms", "192.0.2.10"]
    assert scope["credentials"] == [
        {"url": "https://app.example.com/dev/sms", "login": "demo", "kind": "password", "password": "Example-1"}]
    assert scope["technologies"] == ["Debian 13", "Docker", "Flask (gunicorn, gevent)", "PostgreSQL 16.2"]
    assert scope["outOfScope"] == ["https://example.com/", "https://status.example.com/", "OVH", "Sentry", "GitHub"]
    assert scope["rules"] == ["dos", "load", "fuzz", "forms"]
    assert scope["forbidden"][1].startswith("Commande web")


def test_an_english_brief_with_titles_of_several_kinds():
    scope = scopes.parse("## In scope:\n- *.shop.example\n- 198.51.100.0/24\n**Out of scope**\n* pay.shop.example, Stripe\n"
                         "Accounts\nadmin.shop.example login: a@b.example password: x.y-z\nRules: no brute force\n")
    assert scope["targets"] == ["*.shop.example", "198.51.100.0/24"]
    assert scope["outOfScope"] == ["pay.shop.example", "Stripe"]
    assert scope["credentials"] == [
        {"url": "https://admin.shop.example", "login": "a@b.example", "kind": "password", "password": "x.y-z"}]
    assert scope["rules"] == ["fuzz"]


def test_sessions_in_a_brief():
    scope = scopes.clean(scopes.parse(
        "Targets\nhttps://app.example.com/?token=1\nhttps://a.example/in # login: demo / cookie: sid=abc.example.net; lang=fr\n"
        "https://b.example/ # token: Bearer aaa.bbb.ccc\nhttps://c.example/\nToken: X-API-Key: key-12345\n"))
    assert scope["targets"] == ["https://app.example.com/?token=1", "https://a.example/in", "https://b.example/", "https://c.example/"]
    assert [(c["url"], c["login"], c["kind"], c["password"]) for c in scope["credentials"]] == [
        ("https://a.example/in", "demo", "cookie", "sid=abc.example.net; lang=fr"),
        ("https://b.example/", "with a token", "token", "aaa.bbb.ccc"),
        ("https://c.example/", "with a token", "token", "X-API-Key: key-12345")]
    text = scopes.to_text(scope)
    assert not any(secret in text for secret in ("abc.example", "aaa.bbb", "key-12345"))
    assert scopes.clean(scopes.parse(text), saved=scope) == scope
    # Pieces of a cookie are hidden too, but not its short words
    assert set(scopes.secrets_of(scope)) == {"sid=abc.example.net; lang=fr", "abc.example.net", "aaa.bbb.ccc", "X-API-Key: key-12345", "key-12345"}


def test_the_secret_of_another_kind_is_not_reused():
    saved = scopes.clean({"credentials": [{"url": "https://a.example/", "login": "demo", "password": "Example-1"}]})
    assert saved["credentials"][0]["kind"] == "password"  # as saved before the engine 1.5
    with pytest.raises(ValueError, match="Enter the token"):
        scopes.clean({"credentials": [{"url": "https://a.example/", "login": "demo", "kind": "token"}]}, saved)


@pytest.mark.parametrize("kind, secret", [("cookie", "no-equal-sign"), ("cookie", "a=1\nX-Other: 2"), ("token", "two words"), ("token", "é"), ("sso", "x")])
def test_refused_sessions(kind, secret):
    with pytest.raises(ValueError):
        scopes.clean({"credentials": [{"url": "https://a.example/", "login": "demo", "kind": kind, "password": secret}]})


def test_the_text_of_a_scope_gives_the_same_scope():
    scope = scopes.clean(scopes.parse(BRIEF))
    scope["forbidden"].pop()  # the rule stays without its sentence
    text = scopes.to_text(scope)
    assert "Example-1" not in text and "Form submission" in text
    again = scopes.clean(scopes.parse(text), saved=scope)
    assert {**again, "forbidden": None} == {**scope, "forbidden": None}
    assert scopes.clean(scopes.parse(scopes.to_text(again)), saved=again) == again


@pytest.mark.parametrize("data", [
    {"targets": ["ftp://a.example"]}, {"targets": ["two words"]}, {"targets": ["x" * 2000]}, {"credentials": [{"url": "https://a.example", "login": "x"}]},
    {"credentials": [{"url": "", "login": "x", "password": "y"}]}, {"credentials": [{"url": "https://*.a.example", "login": "x", "password": "y"}]}])
def test_refused_scopes(data):
    with pytest.raises(ValueError):
        scopes.clean(data)


# ── Files ─────────────────────────────────────────────────────────────────────

@pytest.fixture
def folder(monkeypatch, tmp_path):
    monkeypatch.setattr(scopes, "FOLDER", tmp_path / "scopes")
    return tmp_path / "scopes"


def test_passwords_stay_in_the_file(folder):
    account = {"url": "https://a.example/login", "login": "demo", "password": "Example-1"}
    scopes.save("acme", "a.example", {"credentials": [account]})
    shown = scopes.every()
    assert shown[0]["client"] == "acme" and shown[0]["target"] == "a.example" and "Example-1" not in json.dumps(shown)
    scopes.save("acme", "a.example", {**shown[0]["scope"], "rules": ["dos"]})
    assert scopes.load("acme", "a.example")["credentials"] == [{**account, "kind": "password"}]
    scopes.save("acme", "a.example", {})
    assert scopes.load("acme", "a.example") is None and scopes.every() == []


def test_a_damaged_scope_stops_the_scan(folder, offline, tmp_path):
    file = scopes.file_of("acme", "a.example")
    file.parent.mkdir(parents=True)
    file.write_text("{")
    with pytest.raises(ValueError, match="cannot be read"):
        scopes.load("acme", "a.example")
    file.write_text('{"scope": {"targets": ["ftp://x"]}}')
    with pytest.raises(SystemExit, match="cannot be used"):
        main.main(["-t", "a.example", "--output-dir", str(tmp_path / "out"), "--scope", str(file)])


# ── Limits ────────────────────────────────────────────────────────────────────

def test_what_is_out_of_scope():
    scope = make(targets=["https://app.example.com/"], outOfScope=[
        "https://example.com/", "*.example.com", "https://app.example.com/admin", "http://other.example:8080", "192.0.2.0/28", "OVH"])
    out = ["https://example.com/x", "https://kuma.example.com/", "https://app.example.com/admin", "https://app.example.com/a/../admin/x?y=1",
           "https://app.example.com/%61dmin", "http://other.example:8080/", "http://192.0.2.3/"]
    kept = ["https://app.example.com/", "https://app.example.com/administration", "http://other.example/", "http://192.0.2.200/", "https://ovh.com/"]
    assert [url for url in out if not scope.excludes_url(url)] == [] and [url for url in kept if scope.excludes_url(url)] == []
    assert scope.why_excluded("name.example", ["192.0.2.3"]) and not scope.why_excluded("app.example.com", ["198.51.100.1"])
    assert scope.excluded_part("app.example.com") and not scope.excluded_part("other.example")


def test_only_listed_targets_are_scanned(offline, monkeypatch, tmp_path):
    addresses = {"app.example.com": ["192.0.2.10"], "kuma.example.com": ["192.0.2.99"]}
    monkeypatch.setattr(orchestrator, "resolve_domain_to_ips", lambda name: addresses.get(name, []))
    monkeypatch.setattr(orchestrator, "run_sublist3r", lambda *a, **k: pytest.fail("subdomains are not targets"))
    calls = []
    monkeypatch.setattr(orchestrator, "run_dir_bruteforce", lambda *a, **k: calls.append("dir"))
    monkeypatch.setattr(orchestrator, "run_cloud_bucket_detection", lambda *a, **k: calls.append(k["guess"]) or [])
    audit("app.example.com", tmp_path, scope=scopes.clean({
        "targets": ["https://app.example.com/x", "192.0.2.10", "kuma.example.com"], "outOfScope": ["192.0.2.99"], "rules": ["fuzz", "load"],
        "credentials": [{"url": "https://elsewhere.example/", "login": "demo", "password": "Example-1"}]}))
    text = (tmp_path / "report.json").read_text(encoding="utf-8")
    report = json.loads(text)
    assert list(report["subdomains"]) == ["app.example.com"] and "Example-1" not in text
    assert [s["host"] for s in report["scope"]["skipped"]] == ["kuma.example.com"]
    assert report["scope"]["rules"] == ["Load tests", "Mass fuzzing"] and report["scope"]["credentials"][0]["state"] == "unused"
    checks = {c["name"]: c for c in report["subdomains"]["app.example.com"]["checks"]}
    assert checks["Dir bruteforce"]["state"] == "skipped" and "forbids" in checks["Param discovery"]["reason"]
    assert calls == [False]


def test_wildcards_add_subdomains_without_the_excluded_ones(offline, tmp_path):
    audit("example.com", tmp_path, scope=scopes.clean({"targets": ["*.example.com"], "outOfScope": ["www.example.com"]}))
    assert list(json.loads((tmp_path / "report.json").read_text())["subdomains"]) == ["example.com"]


def test_nothing_runs_when_everything_is_out_of_scope(offline, monkeypatch, tmp_path):
    monkeypatch.setattr(orchestrator, "nmap_service_scan", lambda *a, **k: pytest.fail("out of scope"))
    assert audit("example.com", tmp_path, scope=scopes.clean({"outOfScope": ["example.com", "*.example.com"]})) is None


def test_ai_runs_within_a_scope(offline, monkeypatch, tmp_path):
    used = {}
    monkeypatch.setattr(main, "run_audit", lambda **options: used.update(options))
    monkeypatch.setenv("ENABLE_AI", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-example")
    brief = tmp_path / "scope.txt"
    brief.write_text(BRIEF, encoding="utf-8")
    main.main(["-t", "app.example.com", "--output-dir", str(tmp_path), "--scope", str(brief)])
    assert used["enable_ai"] is True and used["scope"]["rules"] == ["dos", "load", "fuzz", "forms"]


def test_the_limits_of_nuclei():
    assert limits_of(Scope()) == []
    limits = " ".join(limits_of(make(rules=["dos", "load"], outOfScope=["a.example"])))
    assert "-exclude-tags dos" in limits and "-rate-limit 30" in limits and "-disable-redirects" in limits


def test_known_technologies():
    scope = make(technologies=["Debian 13", "PostgreSQL 16.2", "nginx/1.24.0", "Docker"])
    assert scope.software() == {"postgresql": "16.2", "nginx": "1.24.0"} and scope.database() == "PostgreSQL"


# ── A site with an account ────────────────────────────────────────────────────

@pytest.fixture
def site():
    """A login with a hidden token, pages behind it, and a list of every request."""
    asked = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def answer(self, body="", status=200, kind="text/html", **headers):
            self.send_response(status)
            for name, value in {"Content-Type": kind, "Content-Length": len(body.encode()), **headers}.items():
                self.send_header(name.replace("_", "-"), str(value))
            self.end_headers()
            self.wfile.write(body.encode())

        def do_GET(self):
            asked.append(f"GET {self.path}")
            member = "session=ok" in self.headers.get("Cookie", "")
            path = self.path.split("?")[0]
            if path == "/basic":
                good = self.headers.get("Authorization") == "Basic ZGVtbzpFeGFtcGxlLTE="
                return self.answer("<title>Basic</title>") if good else self.answer("", 401, WWW_Authenticate="Basic")
            if path in ("/api", "/api/away"):
                asked.append(self.headers.get("X-API-Key"))
                if path == "/api/away":
                    return self.answer("", 302, Location=f"http://localhost:{self.server.server_port}/outside")
                return self.answer("<title>API</title>") if self.headers.get("X-API-Key") == "key-12345" else self.answer("", 401)
            if path == "/outside":
                asked.append(f"outside got {self.headers.get('X-API-Key')} {self.headers.get('Cookie')}")
            if path == "/away":
                return self.answer("", 302, Location=f"http://localhost:{self.server.server_port}/outside")
            if path == "/app.js":
                return self.answer("const api = 'http://localhost:1/x'; // admin dev", kind="text/javascript")
            if path in ("/sms", "/sms/history") and not member:
                return self.answer("", 302, Location="/login")
            self.answer({
                "/": '<a href="/login">l</a><a href="/away">w</a><a href="/secret/a">s</a><script src="/app.js"></script>',
                "/login": '<title>Login</title><form method="post" action="/login"><input type="hidden" name="token" value="t1">'
                          '<input name="username"><input type="password" name="pw"></form>',
                "/sms": '<title>SMS</title><a href="/sms/history?q=1">h</a><a href="/logout">o</a><a href="/sms/delete?id=1">d</a>'
                        '<form method="post" action="/sms/send"><input name="text"></form>',
                "/sms/history": "<title>History</title>",
            }.get(path, ""), 200)

        def do_POST(self):
            data = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            asked.append(f"POST {self.path}")
            if self.path == "/login" and data.get("token") == ["t1"] and data.get("username") == ["demo"] and data.get("pw") == ["Example-1"]:
                return self.answer("", 302, Location="/sms", Set_Cookie="session=ok; Path=/; HttpOnly")
            self.answer('<form method="post"><input name="username"><input type="password" name="pw"></form>')

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", asked
    server.shutdown()


def account(url, password="Example-1"):
    return login.Account({"url": url, "login": "demo", "password": password})


def test_no_request_leaves_the_scope(site):
    base, asked = site
    scope = make(outOfScope=["http://localhost", f"{base}/secret"])
    before = requests.Session.send
    with scope.enforced():
        with pytest.raises(OutOfScope):
            requests.get(f"{base}/secret/a")
        found = crawler.crawl_site(base, 2, 20, 5, skip=scope.excludes_url)
    assert requests.Session.send is before
    assert [f["redirects_to"].split("/")[-1] for f in found["files"] if "redirects_to" in f] == ["outside"]
    assert found["not_visited"] == [f"{base}/secret/a"]
    assert not any("outside" in line or "secret" in line for line in asked)


def test_an_account_opens_the_pages_behind_the_login(site):
    base, asked = site
    demo = account(f"{base}/sms")
    with make(rules=["dos"]).enforced():
        assert demo.sign_in(5) and demo.start == f"{base}/sms"
        with login.signed_in(demo):
            found = crawler.crawl_site(demo.start, 2, 20, 5, skip=login.risky)
            xss_scan.scan_xss(found["pages"], 5, forms=False)
        titles = {p["title"] for p in crawler.crawl_site(f"{base}/sms", 1, 20, 5)["pages"]}
    assert {p["title"] for p in found["pages"]} == {"SMS", "History"} and titles == {"Login"}
    assert sorted(found["not_visited"]) == [f"{base}/logout", f"{base}/sms/delete?id=1"]
    assert [line for line in asked if line.startswith("POST")] == ["POST /login"]  # nothing was sent


def test_a_refused_account_is_tried_once(site):
    base, asked = site
    wrong = account(f"{base}/login", "Wrong-1")
    assert not wrong.sign_in(5) and "refused" in wrong.reason and asked.count("POST /login") == 1
    assert not account(f"{base}/app.js").sign_in(5)


def test_basic_authentication(site):
    base, _ = site
    demo = account(f"{base}/basic")
    assert demo.sign_in(5) and not account(f"{base}/basic", "Wrong-1").sign_in(5)
    with make(rules=["dos"]).enforced(), login.signed_in(demo):
        assert requests.get(f"{base}/basic").status_code == 200


def session(url, kind, secret):
    return login.Account({"url": url, "login": "demo", "kind": kind, "password": secret})


def test_the_cookie_of_an_open_session(site, tmp_path):
    base, asked = site
    demo = session(f"{base}/sms", "cookie", "session=ok; lang=fr")
    assert demo.sign_in(5) and demo.doubt is None and not any(line.startswith("POST") for line in asked)
    with make(rules=["dos"]).enforced(), login.signed_in(demo):
        assert "SMS" in requests.get(f"{base}/sms").text
    assert {c["name"] for c in demo.browser_cookies()} == {"session", "lang"} and demo.browser_headers(base) == {}
    assert demo.sqlmap_args(tmp_path / "cookies.txt")[0] == "--load-cookies" and "session\tok" in (tmp_path / "cookies.txt").read_text()

    old = session(f"{base}/sms", "cookie", "session=old")
    assert not old.sign_in(5) and "expired" in old.reason
    useless = session(f"{base}/", "cookie", "session=ok")
    assert useless.sign_in(5) and "same without the cookie" in useless.doubt


def test_a_token_only_goes_to_its_site(site, tmp_path):
    base, asked = site
    demo = session(f"{base}/api", "token", "X-API-Key: key-12345")
    assert demo.sign_in(5) and not session(f"{base}/api", "token", "X-API-Key: other").sign_in(5)
    assert demo.sqlmap_args(tmp_path / "cookies.txt") == ["--headers", "X-API-Key: key-12345"]
    assert demo.browser_headers(f"{base}/x") == {"X-API-Key": "key-12345"} and demo.browser_headers("http://localhost/") == {}
    away = session(f"{base}/api/away", "token", "X-API-Key: key-12345")
    assert not away.sign_in(5) and "localhost" in away.reason
    assert not any(line and line.startswith("outside") for line in asked)
    assert session(base, "token", "abc")._password == "abc" and login.header_of("abc") == ("Authorization", "Bearer abc")


def test_the_browser_does_not_give_the_token_to_another_site(site):
    sync_api = pytest.importorskip("playwright.sync_api")
    from core import dom_xss
    base, asked = site
    demo = session(f"{base}/api", "token", "X-API-Key: key-12345")
    assert demo.sign_in(5)
    asked.clear()
    with sync_api.sync_playwright() as p:
        browser = dom_xss._launch(p, [])
        if not browser:
            pytest.skip("No browser is installed")
        browser.close()
    dom_xss.scan_dom_xss([{"url": f"{base}/api"}, {"url": f"{base}/api/away"}], timeout=5, headers=demo.browser_headers)
    assert "key-12345" in asked and not any(line and line.startswith("outside") for line in asked)


def test_basic_auth_reaches_sqlmap_and_the_browser(site, tmp_path):
    """A Basic account has no cookie, so sqlmap and Playwright get the credentials another way."""
    base, _ = site
    basic = account(f"{base}/basic")
    assert basic.sign_in(5)
    cookie = tmp_path / "cookies.txt"
    assert basic.sqlmap_args(cookie) == ["--auth-type", "Basic", "--auth-cred", "demo:Example-1"]
    assert basic.browser_auth() == {"username": "demo", "password": "Example-1"}
    assert not cookie.exists()  # the password is not written to disk

    form = account(f"{base}/login")
    assert form.sign_in(5)
    assert form.sqlmap_args(cookie) == ["--load-cookies", str(cookie)] and cookie.exists()
    assert form.browser_auth() is None


def test_a_whole_scan_with_an_account(site, offline, monkeypatch, tmp_path):
    base, asked = site
    for name, module in {"crawl_site": crawler, "probe_base": None}.items():
        if module:
            monkeypatch.setattr(orchestrator, name, getattr(module, name))
    monkeypatch.setattr(form_analyzer, "detect_login_forms", lambda pages, timeout: [])
    monkeypatch.setattr(orchestrator, "run_httpx", lambda *a, **k: [{"url": base}])
    monkeypatch.setattr(orchestrator, "probe_base", lambda *a: {"status": 200, "headers": {}, "html_snippet": "", "final_url": f"{base}/"})
    audit("127.0.0.1", tmp_path, do_sqli=False, do_dom_xss=False, scope=scopes.clean({
        "targets": [f"{base}/hidden"], "rules": ["forms"],
        "credentials": [{"url": f"{base}/login", "login": "demo", "password": "Example-1"}]}))
    text = (tmp_path / "report.json").read_text(encoding="utf-8")
    host, scope = json.loads(text)["subdomains"]["127.0.0.1"], json.loads(text)["scope"]
    pages = {p["url"].removeprefix(base): p for p in host["pages"]}
    assert pages["/hidden"]["found"] == "scope" and pages["/sms/history?q=1"]["login"] == "demo" and "login" not in pages["/login"]
    assert "html" not in pages["/login"] and "Example-1" not in text and scope["credentials"][0]["state"] == "ok"
    assert [line for line in asked if line.startswith("POST")] == ["POST /login"]


def test_only_real_internal_addresses_are_internal(site):
    base, _ = site
    scripts = js_secrets.load_scripts([{"url": f"{base}/", "html": '<script src="/app.js"></script>'}], 5)
    assert [f["match"] for f in js_secrets.scan_js_secrets(scripts)] == ["http://localhost:1/x"]


def test_entries_are_read_as_people_write_them():
    assert Entry("https://a.example:443/").covers_host("a.example") and not Entry("https://a.example/x").covers_host("a.example")
    assert Entry("[2001:db8::1]").covers_host("2001:db8::1")


def test_a_machine_without_a_domain_can_be_excluded():
    limits = Scope(scopes.clean({"outOfScope": ["intranet", "GitHub", "Some Company"]}))
    assert limits.excludes_url("http://intranet:8080/x") and limits.why_excluded("INTRANET")
    assert not limits.excludes_url("https://github.com/") and not limits.excludes_url("http://app.example.com/")
