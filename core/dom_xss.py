"""
DOM XSS scanner using Playwright headless browser.
Injects XSS payloads into URL parameters and URL fragments, then monitors
for triggered alert/confirm/prompt dialogs and DOM sinks.

Falls back gracefully if playwright is not installed.
"""
import logging
import re
import urllib.parse
from pathlib import Path

from core.tools import installed_browser

log = logging.getLogger("recon-audit")

_PAYLOADS = [
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
    "'><script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
    "';alert(1)//",
    "</script><script>alert(1)</script>",
]

# The number tells which parameter was run
_ROUTE_PAYLOAD = "<img src=x onerror=alert({})>"
ROUTE_WAIT = 4000
ROUTES_AT_ONCE = 5

_FRAGMENT_PAYLOADS = [
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "javascript:alert(1)",
]


def _playwright_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
        return True
    except ImportError:
        return False


def _get_url_params(url: str) -> list[str]:
    """Return list of parameter names in a URL."""
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query)
    return list(qs.keys())


def _inject_param(url: str, param: str, payload: str) -> str:
    """Replace the value of *param* in *url* with *payload*."""
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    new_query = urllib.parse.urlencode(qs, doseq=True)
    return urllib.parse.urlunparse(parsed._replace(query=new_query))


def _inject_fragment(url: str, payload: str) -> str:
    """Append payload as URL fragment."""
    parsed = urllib.parse.urlparse(url)
    return urllib.parse.urlunparse(parsed._replace(fragment=urllib.parse.quote(payload)))


def _route_url(address: str, names: list, kept=None) -> str:
    """The route with a payload in each parameter, or in the one kept."""
    values = {name: _ROUTE_PAYLOAD.format(number) for number, name in enumerate(names) if kept in (None, name)}
    return f"{address}?{urllib.parse.urlencode(values, quote_via=urllib.parse.quote)}"


def _test_routes(context, routes: list, timeout: int) -> list:
    """
    A screen loads the whole site again, then waits for the server: all its parameters are tested at once, on a few screens
    together. A parameter that the first route, the home page, already runs is only reported there.
    """
    findings, at_home = [], set()
    groups = [routes[:1]] + [routes[i:i + ROUTES_AT_ONCE] for i in range(1, len(routes), ROUTES_AT_ONCE)]
    for group in filter(None, groups):
        opened = []
        for route in group:
            address, _, query = route.partition("?")
            names = [name for name, _ in urllib.parse.parse_qsl(query)]
            page, said = context.new_page(), []
            page.on("dialog", lambda dialog, said=said: (said.append(dialog.message), dialog.dismiss()))
            opened.append((page, address, names, said))
            try:
                page.goto(_route_url(address, names), wait_until="commit", timeout=timeout * 1000)
            except Exception as e:
                log.debug("Playwright error on %s: %s", address, e)
        opened[0][0].wait_for_timeout(ROUTE_WAIT)
        for page, address, names, said in opened:
            page.close()
            # The site can also open messages of its own
            run = {names[int(text)] for text in said if text.isdigit() and int(text) < len(names)}
            for name in sorted(run - at_home):
                url = _route_url(address, names, name)
                findings.append({"url": url, "payload": _ROUTE_PAYLOAD.format(names.index(name)), "trigger": "dialog",
                                 "severity": "HIGH", "context": f"param:{name}"})
                log.info("DOM XSS triggered: %s [dialog] via param:%s", url, name)
            if group is groups[0]:
                at_home = run
    return findings


def _launch(p, arguments: list):
    """The Chromium of Playwright, or the browser of this computer."""
    problem, other = None, installed_browser()
    for channel in (None, other[0]) if other else (None,):
        try:
            return p.chromium.launch(headless=True, args=arguments, channel=channel)
        except Exception as e:
            problem = problem or e
    log.warning("Playwright could not launch browser: %s", problem)
    return None


def _send_with(route, headers, allowed):
    """
    Send a request of the browser with the headers of a session. The redirects are followed here: the browser would
    send the same headers to wherever they lead.
    """
    url = route.request.url
    for _ in range(5):
        more = headers(url)
        if not more or allowed and not allowed(url):
            break
        answer = route.fetch(url=url, headers={**route.request.headers, **{name.lower(): value for name, value in more.items()}},
                             max_redirects=0)
        if not (300 <= answer.status < 400 and answer.headers.get("location")):
            return route.fulfill(response=answer)
        url = urllib.parse.urljoin(url, answer.headers["location"])
    route.abort()


def scan_dom_xss(pages: list[dict], timeout: int = 15, allowed=None, cookies: list | None = None,
                 blocked: list | None = None, auth: dict | None = None, headers=None, routes: list | None = None) -> list[dict]:
    """
    Run DOM XSS tests via Playwright against crawled pages.
    allowed(url): false for an address that the browser must not load. blocked: names it must not reach, even through
    a redirect, which allowed() does not see. cookies: session to use. auth: HTTP Basic credentials, or None.
    routes: screens that the scripts of the site show, with their parameters (see core/script_links.py).
    headers(url): more headers for a request, such as the token of a session.

    Returns list of findings:
    [
      {
        "url": "http://example.com/search?q=<payload>",
        "payload": "<img src=x onerror=alert(1)>",
        "trigger": "dialog" | "dom_sink",
        "severity": "HIGH",
        "context": "param:q" | "fragment",
      }
    ]
    """
    if not _playwright_available():
        log.debug("playwright not installed — skipping DOM XSS")
        return []

    from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout

    findings = []
    seen = set()

    # Collect unique URLs with query parameters + their base URLs for fragment tests
    test_targets = []
    for page in pages:
        url = page.get("url", "")
        if not url or not url.startswith("http"):
            continue
        params = _get_url_params(url)
        if not params and (page.get("status") or 200) >= 400:
            continue  # an error page runs none of the scripts of the site
        for param in params:
            for payload in _PAYLOADS:
                injected = _inject_param(url, param, payload)
                key = (injected, "param:" + param)
                if key not in seen:
                    seen.add(key)
                    test_targets.append({"url": injected, "context": "param:" + param, "payload": payload})
        # Fragment-based
        for payload in _FRAGMENT_PAYLOADS:
            injected = _inject_fragment(url, payload)
            key = (injected, "fragment")
            if key not in seen:
                seen.add(key)
                test_targets.append({"url": injected, "context": "fragment", "payload": payload})

    if not test_targets and not routes:
        return []

    log.info("DOM XSS: testing %d URL+payload combinations via Playwright...", len(test_targets))

    rules = ["--host-resolver-rules=" + ",".join(f"MAP {name} ~NOTFOUND" for name in blocked)] if blocked else []
    with sync_playwright() as p:
        browser = _launch(p, ["--no-sandbox", "--disable-dev-shm-usage", *rules])
        if not browser:
            return []

        context = browser.new_context(ignore_https_errors=True, http_credentials=auth)
        if cookies:
            context.add_cookies(cookies)
        if allowed or headers:
            def pass_on(route):
                url = route.request.url
                if allowed and not allowed(url):
                    route.abort()
                elif headers and headers(url):
                    _send_with(route, headers, allowed)
                else:
                    route.continue_()
            context.route("**/*", pass_on)

        for target in test_targets:
            test_url = target["url"]
            context_label = target["context"]
            payload = target["payload"]

            triggered = False
            trigger_type = None

            page_obj = context.new_page()
            try:
                def _on_dialog(dialog):
                    nonlocal triggered, trigger_type
                    triggered = True
                    trigger_type = "dialog"
                    dialog.dismiss()

                page_obj.on("dialog", _on_dialog)

                page_obj.goto(test_url, wait_until="domcontentloaded", timeout=timeout * 1000)
                page_obj.wait_for_timeout(800)  # brief wait for JS execution

                # Also check DOM for payload reflection in potentially dangerous sinks
                if not triggered:
                    try:
                        body = page_obj.content()
                        payload_encoded = urllib.parse.quote(payload)
                        if payload in body or payload_encoded in body:
                            # Check if it landed inside a script tag or event handler
                            if re.search(
                                r"<script[^>]*>[^<]*" + re.escape(payload[:20]),
                                body, re.IGNORECASE | re.DOTALL
                            ) or "onerror=" + payload[:10] in body:
                                triggered = True
                                trigger_type = "dom_sink"
                    except Exception:
                        pass

            except PWTimeout:
                pass
            except Exception as e:
                log.debug("Playwright error on %s: %s", test_url, e)
            finally:
                try:
                    page_obj.close()
                except Exception:
                    pass

            if triggered:
                finding = {
                    "url": test_url,
                    "payload": payload,
                    "trigger": trigger_type,
                    "severity": "HIGH",
                    "context": context_label,
                }
                findings.append(finding)
                log.info("DOM XSS triggered: %s [%s] via %s", test_url, trigger_type, context_label)

        findings += _test_routes(context, routes or [], timeout)

        try:
            context.close()
            browser.close()
        except Exception:
            pass

    return findings
