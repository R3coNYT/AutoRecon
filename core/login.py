"""Sign in to a site with an account of the scope, and send its session with the requests of a check."""
import re
from contextlib import contextmanager
from contextvars import ContextVar
from urllib.parse import urljoin, urlsplit

import requests
from bs4 import BeautifulSoup
from requests.cookies import RequestsCookieJar, extract_cookies_to_jar, get_cookie_header

UA = {"User-Agent": "ReconAudit/1.0"}
_USER = re.compile(r"user|login|mail|ident|name|compte|account", re.I)
# Behind a login, following one of these links ends the session or changes data
_RISKY = re.compile(
    r"log[-_]?(?:out|off)|sign[-_]?(?:out|off)|d[eé]conn|delet|supprim|remov|destroy|cancel|annul|reset|disabl|desactiv|"
    r"revoke|purge|clear|send|envoy|unsubscribe|desinscri|approve|valider|pay(?:er|ment)?\b|restart|reboot|shutdown", re.I)

_acting: ContextVar = ContextVar("account", default=None)


def acting():
    """The account whose session the current thread uses, if any."""
    return _acting.get()


@contextmanager
def signed_in(account):
    """Requests to the site of the account carry its session. Without an account, nothing changes."""
    token = _acting.set(account)
    try:
        yield
    finally:
        _acting.reset(token)


def risky(url: str) -> bool:
    parts = urlsplit(url)
    return bool(_RISKY.search(f"{parts.path}?{parts.query}"))


def _origin(url: str) -> tuple:
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or "").lower(), parts.port or {"http": 80, "https": 443}.get(parts.scheme)


def _login_form(html: str):
    """(form, name of the user field, name of the password field) of a page, or None."""
    for form in BeautifulSoup(html, "html.parser").find_all("form"):
        user = password = None
        for field in form.find_all("input"):
            kind, name = (field.get("type") or "text").lower(), field.get("name")
            if name and kind == "password":
                password = password or name
            elif name and kind in ("text", "email", "tel") and not password and (user is None or _USER.search(name)):
                user = name
        if password:
            return form, user, password
    return None


class Account:
    def __init__(self, credential: dict):
        self.url, self.login, self._password = credential["url"], credential["login"], credential["password"]
        self.state, self.reason = "unused", None
        self.start = None  # page reached once signed in
        self.jar = RequestsCookieJar()
        self._basic = False
        self._origin = _origin(self.url)

    @property
    def host(self) -> str:
        return self._origin[1]

    def sign_in(self, timeout: int) -> bool:
        """One attempt only: an account can be locked by several."""
        try:
            self.reason = self._sign_in(timeout)
        except requests.RequestException as e:
            self.reason = str(e) or type(e).__name__
        self.state = "failed" if self.reason else "ok"
        return not self.reason

    def _sign_in(self, timeout) -> str | None:
        """Returns why it failed."""
        with requests.Session() as session:
            session.headers.update(UA)
            page = session.get(self.url, timeout=timeout)
            if page.status_code == 401 and "basic" in page.headers.get("WWW-Authenticate", "").lower():
                page = session.get(self.url, timeout=timeout, auth=(self.login, self._password))
                if page.status_code == 401:
                    return "The login or the password was refused"
                self._basic, self._origin, self.start = True, _origin(page.url), page.url
                return None
            found = _login_form(page.text)
            if not found:
                return f"No login form was found on this page (status {page.status_code}). It may need JavaScript"
            form, user, password = found
            action = urljoin(page.url, form.get("action") or page.url)
            if _origin(action) != _origin(page.url):
                return f"The login form sends to another site: {urlsplit(action).netloc}"
            data = {}
            for field in form.find_all("input"):
                kind, name = (field.get("type") or "text").lower(), field.get("name")
                if name and (kind == "hidden" or kind in ("checkbox", "radio") and field.has_attr("checked")):
                    data[name] = field.get("value") or ("on" if kind == "checkbox" else "")
            button = form.find(["button", "input"], attrs={"type": "submit", "name": True})
            if button:
                data[button["name"]] = button.get("value") or ""
            data[password] = self._password
            if user:
                data[user] = self.login
            if (form.get("method") or "get").lower() != "post":
                return "The login form would put the password in the address"
            answer = session.post(action, data=data, timeout=timeout, headers={"Referer": page.url})
            if answer.status_code >= 400:
                return f"The site answered with status {answer.status_code}"
            again = _login_form(answer.text)
            if again and again[2] == password:
                return "The login or the password was refused"
            if not session.cookies:
                return "The site did not open a session"
            self.jar.update(session.cookies)
            self._origin = _origin(answer.url)
            self.start = answer.url
            return None

    def covers(self, url: str) -> bool:
        return _origin(url) == self._origin

    def sign(self, request):
        """Add the session to a request that is ready to go."""
        if self._basic:
            request.headers["Authorization"] = requests.auth._basic_auth_str(self.login, self._password)
            return
        request.headers.pop("Cookie", None)
        cookies = get_cookie_header(self.jar, request)
        if cookies:
            request.headers["Cookie"] = cookies

    def remember(self, answer):
        """Sites can renew the session at any time."""
        for one in [*answer.history, answer]:
            extract_cookies_to_jar(self.jar, one.request, one.raw)

    def browser_cookies(self) -> list[dict]:
        """The session, as Playwright takes it."""
        site = f"{self._origin[0]}://{self._origin[1]}:{self._origin[2]}"
        return [{"name": c.name, "value": c.value or "", "url": site} for c in self.jar]

    def write_cookies(self, path):
        """The session, in the file format of sqlmap and curl."""
        lines = ["# Netscape HTTP Cookie File"]
        for c in self.jar:
            lines.append("\t".join([self._origin[1], "FALSE", c.path or "/", "TRUE" if c.secure else "FALSE",
                                    str(c.expires or 0), c.name, c.value or ""]))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def sqlmap_args(self, cookie_path) -> list[str]:
        """How sqlmap carries this session: HTTP Basic credentials, or a cookie file."""
        if self._basic:
            return ["--auth-type", "Basic", "--auth-cred", f"{self.login}:{self._password}"]
        self.write_cookies(cookie_path)
        return ["--load-cookies", str(cookie_path)]

    def browser_auth(self) -> dict | None:
        """HTTP Basic credentials for Playwright, or None when the session is in cookies."""
        return {"username": self.login, "password": self._password} if self._basic else None
