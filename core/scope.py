"""
What was agreed for a target: the pages and hosts to test, accounts, known technologies, what is out of scope
and what is forbidden. The CLI, the app and the scan all use this file.

A scope is a dictionary:
  targets       pages, names, *.names, addresses and ranges. When there are some, nothing else is scanned
  credentials   {url, login, kind, password} of accounts to test with. kind says what "password" holds: a password, the
                cookies of an open session ("a=1; b=2"), or a token ("eyJ…", or "X-API-Key: …" for another header)
  technologies  known software, such as "PostgreSQL 18.1"
  outOfScope    same as targets, never contacted. Other words ("OVH") are only shown in the report
  rules         names of RULES, which the scan applies
  forbidden     the rules in the words of the client, shown in the report

It is saved outside the results, which people share, because it holds passwords and sessions.
"""
import ipaddress
import json
import logging
import os
import posixpath
import re
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

import requests

from core.engine import ROOT
from core.login import HEADER as _HEADER, acting, cookies_of, header_of

log = logging.getLogger("recon-audit")

FOLDER = ROOT / "scopes"
EMPTY = {"targets": [], "credentials": [], "technologies": [], "outOfScope": [], "rules": [], "forbidden": []}
MAX_ITEMS, MAX_LENGTH = 500, 1000

KINDS = ("password", "cookie", "token")

# Name: (words for people, how a client may write it)
RULES = {
    "dos": ("Denial of service", r"\bd\W{0,2}o\W{0,2}s\b|\bddos\b|deni\w* (?:de|of) service"),
    "load": ("Load tests", r"\bcharge\b|\bload\b|stress"),
    "fuzz": ("Mass fuzzing", r"\bfuz|brute"),
    "forms": ("Form submission", r"commande|\border|formulaire|\bforms?\b|achat|purchase|e-?mail"),
}


# ── One entry ─────────────────────────────────────────────────────────────────

_NAME = r"(?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.)+[a-z][a-z0-9-]{1,62}"
_URL = re.compile(r"https?://[^\s<>\"',;]+", re.I)
_BARE = re.compile(rf"(?<![\w.@/-])(?:\d{{1,3}}(?:\.\d{{1,3}}){{3}}(?:/\d{{1,2}}(?!\d))?|(?:\*\.)?{_NAME})(?::\d+)?(?:/[^\s<>\"',;]*)?", re.I)


def _network(text: str):
    try:
        return ipaddress.ip_network(text.strip("[]"), strict=False)
    except ValueError:
        return None


def _find_address(text: str) -> str | None:
    """The first page, name, address or range in a text."""
    if _network(text):
        return text
    found = _URL.search(text) or _BARE.search(text)
    return found.group(0).rstrip(".)") if found else None


# ── Reading the commands of the AI scan ───────────────────────────────────────

_LOCAL = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]"}
# A forbidden rule → the AI tools that break it
_FORBIDDEN_TOOLS = {
    "dos": r"\b(?:hping3?|t50|slowloris|goldeneye|torshammer|xerxes|mhddos|hulk)\b|--flood",
    "load": r"(?:^|[;&|]\s*)(?:ab|wrk|siege|locust|k6|vegeta|boom|hey)\b|\bapachebench\b",
    "fuzz": r"\b(?:ffuf|gobuster|dirb|dirbuster|feroxbuster|wfuzz|dirsearch|hydra|medusa|ncrack|patator|dalfox|arjun|x8)\b|nuclei\b[^|;]*-fuzz",
}
_OUTPUT_FLAG = re.compile(r"-o[NXGASJ]|--output|-w|--wordlist|-iL|--input-file")
_FILE_EXT = re.compile(r"\.(?:txt|xml|json|html?|csv|log|md|out|gnmap|nmap|conf|cfg|ya?ml|png|pdf|db|lst|list)$", re.I)


def hosts_in_command(command: str) -> list[str]:
    """Best-effort: the hosts, addresses and URLs a shell command would contact."""
    found, skip_next = [], False
    for raw in command.split():
        if skip_next:
            skip_next = False
            continue
        if _OUTPUT_FLAG.fullmatch(raw):
            skip_next = True
            continue
        token = raw.split("=", 1)[1] if raw.startswith("-") and "=" in raw else "" if raw.startswith("-") else raw
        token = token.strip("'\"`()<>")
        if not token:
            continue
        url = _URL.search(token)
        if url:
            found.append(url.group(0).rstrip(".,);"))
            continue
        if _FILE_EXT.search(token):
            continue
        bare = _BARE.search(token)
        if bare:
            host = bare.group(0).rstrip(".,);")
            if host and not _FILE_EXT.search(host):
                found.append(host)
    return list(dict.fromkeys(found))


class Entry:
    """A page, name, *.name, address or range."""

    def __init__(self, text: str):
        self.text, self.suffix, self.name, self.port, self.path = text, None, None, None, None
        self.network = _network(text)
        if self.network:
            return
        parts = urlsplit(text if "://" in text else f"//{text}")
        host = (parts.hostname or "").rstrip(".")
        if parts.scheme not in ("", "http", "https") or not re.fullmatch(rf"(?:\*\.)?{_NAME}|localhost|[\w-]+|[\d.]+|[\da-f:]+", host, re.I):
            raise ValueError(f"This is not a page, a name or an IP address: {text}")
        if parts.port and parts.port != {"http": 80, "https": 443}.get(parts.scheme):
            self.port = parts.port
        if parts.path.strip("/*"):
            self.path = _path(parts.path.rstrip("*"))
        if host.startswith("*."):
            self.suffix = host[1:]
        else:
            self.name = host
            if not self.port and not self.path:
                self.network = _network(host)

    @property
    def is_page(self) -> bool:
        return self.text.lower().startswith(("http://", "https://"))

    def covers_host(self, host: str) -> bool:
        """Whether the entry is about the whole of a host."""
        if self.network:
            address = _network(host)
            return bool(address) and address.version == self.network.version and address.subnet_of(self.network)
        if self.port or self.path:
            return False
        return host == self.name or bool(self.suffix) and host.endswith(self.suffix)

    def covers_url(self, host: str, port: int | None, path: str) -> bool:
        if not self.port and not self.path:
            return self.covers_host(host)
        same_host = host == self.name or bool(self.suffix) and host.endswith(self.suffix)
        return same_host and self.port in (None, port) and (
            not self.path or path == self.path or path.startswith(self.path.rstrip("/") + "/"))


def _path(path: str) -> str:
    """The path as the server reads it: /a/../b is /b."""
    return posixpath.normpath("/" + unquote(path).lstrip("/"))


def _entries(items: list) -> list[Entry]:
    entries = []
    for item in items:
        try:
            # A single word can be the name of a machine, and the name of a company matches none
            entries.append(Entry(item))
        except ValueError:
            continue
    return entries


# ── The whole scope ───────────────────────────────────────────────────────────

def clean(data: dict, saved: dict | None = None) -> dict:
    """
    The scope with valid values, or ValueError. A credential without a password keeps the one of `saved`,
    because passwords never go back to the interface.
    """
    if not isinstance(data, dict):
        raise ValueError("Invalid scope.")
    scope = {}
    for key in ("targets", "technologies", "outOfScope", "forbidden"):
        items = [" ".join(str(item).split()) for item in data.get(key) or []]
        scope[key] = list(dict.fromkeys(item for item in items if item))
        if len(scope[key]) > MAX_ITEMS or any(len(item) > MAX_LENGTH for item in scope[key]):
            raise ValueError("This scope is too long.")
    for item in scope["targets"]:
        Entry(item)
    scope["rules"] = [rule for rule in RULES if rule in (data.get("rules") or [])]

    known = {(c["url"], c["login"], c["kind"]): c["password"] for c in (saved or {}).get("credentials", [])}
    accounts = {}
    for item in data.get("credentials") or []:
        url, login = str(item.get("url") or "").strip(), str(item.get("login") or "").strip()
        # Scopes saved before the engine 1.5 only have passwords
        kind, given = item.get("kind") or "password", str(item.get("password") or "").strip()
        if kind not in KINDS:
            raise ValueError(f"Unknown kind of account: {kind}")
        if not url and not login and not given:
            continue
        if "://" not in url:
            url = f"https://{url}"
        if not urlsplit(url).hostname or Entry(url).suffix:
            raise ValueError(f"Enter the page where “{login or 'the account'}” signs in.")
        # A session has no login: the name only tells it apart in the report
        login = login or ("" if kind == "password" else f"with a {kind}")
        secret = _secret(kind, given) if given else known.get((url, login, kind))
        if not login or not secret:
            raise ValueError(f"Enter the login and the password for {url}." if kind == "password" else f"Enter the {kind} for {url}.")
        accounts[url, login] = {"url": url, "login": login, "kind": kind, "password": secret}
    scope["credentials"] = list(accounts.values())
    return {key: scope[key] for key in EMPTY}


def _secret(kind: str, text: str) -> str:
    """A password, cookies or a token as they were pasted, written in one way."""
    if kind == "password":
        return text
    if re.search(r"[\x00-\x1f\x7f]", text) or not text.isascii():
        raise ValueError(f"This {kind} has characters that a browser would not send. Copy it again, on one line.")
    if kind == "cookie":
        text = re.sub(r"^cookie:\s*", "", text, flags=re.I)
        if not cookies_of(text):
            raise ValueError("Cookies are written name=value, separated by semicolons.")
        return text
    text = re.sub(r"^(?:authorization:\s*)?bearer\s+", "", text, flags=re.I)
    if " " in text and not _HEADER.match(text):
        raise ValueError("Enter only the token, or a whole header such as “X-API-Key: …”.")
    return text


def secrets_of(scope: dict | None) -> list[str]:
    """Every text of the accounts that must be hidden, longest first. Short ones would hide ordinary words."""
    found = set()
    for c in (scope or {}).get("credentials", []):
        found.add(c["password"])
        if c["kind"] == "cookie":
            found |= {value for _, value in cookies_of(c["password"])}
        elif c["kind"] == "token":
            found.add(header_of(c["password"])[1].split(" ")[-1])
    return sorted((secret for secret in found if len(secret) >= 5), key=len, reverse=True)


def public(scope: dict) -> dict:
    """Without the passwords, cookies and tokens."""
    return {**scope, "credentials": [{"url": c["url"], "login": c["login"], "kind": c["kind"]} for c in scope["credentials"]]}


def summary(scope: dict) -> str:
    counts = [(len(scope["targets"]), "target"), (len(scope["credentials"]), "account"), (len(scope["technologies"]), "technology"),
              (len(scope["outOfScope"]), "exclusion"), (len(set(scope["rules"]) | set(scope["forbidden"])), "rule")]
    return ", ".join(f"{n} {name if n == 1 else name[:-1] + 'ies' if name.endswith('y') else name + 's'}" for n, name in counts if n)


# ── Files ─────────────────────────────────────────────────────────────────────

def file_of(client: str, target: str) -> Path:
    from core.scan_prep import safe_name
    return FOLDER / safe_name(client) / f"{safe_name(target)}.json"


def _read(file: Path) -> dict | None:
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
        return {"client": data["client"], "target": data["target"], "scope": clean(data["scope"])}
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        # Never scan as if there were no limit
        raise ValueError(f"The scope saved in {file} cannot be read: {e}") from None


def load(client: str, target: str) -> dict | None:
    saved = _read(file_of(client, target))
    return saved and saved["scope"]


def save(client: str, target: str, data: dict) -> dict | None:
    """Save a scope, or remove it when it is empty."""
    from core.scan_prep import check_target
    check_target(target)
    file = file_of(client, target)
    scope = clean(data, load(client, target))
    if scope == EMPTY:
        file.unlink(missing_ok=True)
        return None
    file.parent.mkdir(parents=True, exist_ok=True)
    draft = file.with_suffix(".tmp")
    draft.touch(mode=0o600)
    draft.write_text(json.dumps({"client": file.parent.name, "target": target, "scope": scope}, indent=2), encoding="utf-8")
    os.replace(draft, file)
    return scope


def every() -> list[dict]:
    """Every saved scope: client, target, scope, without the passwords."""
    found = []
    for file in sorted(FOLDER.glob("*/*.json")):
        try:
            saved = _read(file)
        except ValueError as e:
            log.warning("%s", e)
            continue
        if saved:
            found.append({**saved, "scope": public(saved["scope"])})
    return found


# ── Text ──────────────────────────────────────────────────────────────────────

_SECTIONS = [
    ("outOfScope", r"hors[ -](?:du )?(?:perimetre|scope)|out[ -]of[ -]scope|not in scope|exclu\w*"),
    ("targets", r"cibles?|targets?|perimetre|(?:in[ -])?scope|urls?|assets?"),
    ("technologies", r"(?:known )?techno(?:logie|logy|logies)?s?|(?:tech )?stack(?: technique)?|tech"),
    ("forbidden", r"interdit\w*|interdictions?|forbidden|not allowed|prohibited|regles?|rules?|restrictions?"),
    ("credentials", r"credentials?|creds?|identifiants?|comptes?|accounts?|acces"),
]
_LOGIN = re.compile(r"\b(?:login|user(?:name)?|utilisateur|identifiant|compte|e-?mail)\s*[:=]\s*(\S+)", re.I)
_PASSWORD = re.compile(r"\b(?:mdp|mot de passe|pass(?:word|wd)?|pwd)\s*[:=]\s*(\S+)", re.I)
# A session: "cookie: a=1; b=2" goes to the end of the line, "token: …" too because it can be a header
_SESSION = re.compile(r"(?:^|(?<=[\s,;(#]))(cookies?|token|jeton|bearer)\s*[:=]\s*(.+?)\s*$", re.I)
_SAVED = "(saved)"


def _plain(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", text) if not unicodedata.combining(c)).lower()


def _heading(line: str) -> tuple[str, str] | None:
    """("targets", rest of the line) for "Targets", "## Cible :" or "Scope: example.com"."""
    title, colon, rest = line.strip("#*_ ").partition(":")
    title = _plain(title).strip("#*_ ")
    section = next((name for name, words in _SECTIONS if re.fullmatch(words, title)), None)
    return (section, rest.strip("* ")) if section and (colon or not rest) else None


def parse(text: str) -> dict:
    """
    Read a brief written by people, in English or in French: a title for each part (Targets, Technologies, Out of scope,
    Forbidden, Credentials), then one entry per line. "login: x / password: y" on the line of a page is an account, and so is
    "login: x / cookie: a=1; b=2" or "login: x / token: y".
    """
    scope = {key: [] for key in EMPTY}
    section, page = "targets", None
    text = re.sub(r"<br\s*/?>|</(?:p|li|div|h\d)>", "\n", text, flags=re.I)
    text = re.sub(r"</?[a-z][^>]*>", "", text, flags=re.I)
    for line in text.splitlines():
        line = re.sub(r"^\s*[-*•–]\s+", "", line).strip()
        title = _heading(line)
        if title:
            section, line = title
        if not line or line.startswith("#"):
            continue
        entry = re.split(r"\s#", line, maxsplit=1)[0].strip()
        if section in ("targets", "credentials"):
            session = _SESSION.search(line)
            # What follows can look like an address, and must not be read as a target
            before = line[:session.start()] if session else line
            login, password = _LOGIN.search(before), _PASSWORD.search(before)
            starts = [found.start() for found in (login, password, session) if found]
            address = _find_address(entry[:min(starts)].strip() if starts else entry)
            page = address or page
            if address and section == "targets":
                scope["targets"].append(address)
            if page and (session or login and password):
                kind = "password" if not session else "cookie" if session[1].lower().startswith("cookie") else "token"
                secret = session[2] if session else password[1]
                scope["credentials"].append({"url": page if "://" in page else f"https://{page}", "login": login[1].rstrip(",;") if login else "",
                                             "kind": kind, "password": secret if secret != _SAVED else None})
        elif section == "outOfScope":
            address = _find_address(entry)
            scope["outOfScope"] += [address] if address and "," not in entry else \
                [_find_address(part) or part.strip() for part in re.split(r"[,;]", entry)]
        elif section == "technologies":
            scope["technologies"] += [part.strip() for part in re.split(r"[,;](?![^(]*\))", entry)]
        else:
            scope["forbidden"].append(line)
            scope["rules"] += [rule for rule, (_, words) in RULES.items() if re.search(words, _plain(line))]
    for key in EMPTY:
        if key != "credentials":
            scope[key] = list(dict.fromkeys(item for item in scope[key] if item))
    return scope


def to_text(scope: dict) -> str:
    """The scope as parse() reads it, to edit it in the CLI. Saved passwords, cookies and tokens are not shown."""
    said = parse("Forbidden\n" + "\n".join(scope["forbidden"]))["rules"]
    parts = [
        ("Targets", scope["targets"]),
        ("Credentials", [f"{c['url']} # " + (f"login: {c['login']} / " if " " not in c["login"] else "") + f"{c['kind']}: {_SAVED}" for c in scope["credentials"]]),
        ("Technologies", scope["technologies"]),
        ("Out of scope", scope["outOfScope"]),
        ("Forbidden", [*scope["forbidden"], *(RULES[rule][0] for rule in scope["rules"] if rule not in said)]),
    ]
    return "\n".join("\n".join([title, *lines, ""]) for title, lines in parts)


def read_file(path: str) -> dict:
    """A scope written by save(), or a brief. For --scope."""
    text = Path(path).read_text(encoding="utf-8-sig")
    try:
        data = json.loads(text)
    except ValueError:
        data = parse(text)
    return clean(data.get("scope", data) if isinstance(data, dict) else data)


# ── During a scan ─────────────────────────────────────────────────────────────

class OutOfScope(requests.RequestException):
    pass


class Scope:
    """Answers what a scan may do. Without a scope, everything."""

    def __init__(self, data: dict | None = None):
        self.data = data or EMPTY
        self.defined = self.data != EMPTY
        self.targets = [Entry(item) for item in self.data["targets"]]
        self.exclusions = _entries(self.data["outOfScope"])
        self.rules = set(self.data["rules"])
        self.accounts = []  # filled by the scan, see core/login.py
        self.skipped = {}

    def forbids(self, rule: str) -> bool:
        return rule in self.rules

    @property
    def limited(self) -> bool:
        """Whether only the listed targets may be scanned."""
        return bool(self.targets)

    def wildcard(self, domain: str) -> bool:
        """Whether every name under a domain is a target."""
        return not self.limited or any(t.suffix and f".{domain}".endswith(t.suffix) for t in self.targets)

    def hosts(self) -> tuple[list, list, list]:
        """(names and addresses, ranges, domains to enumerate) of the targets."""
        names, ranges, domains = [], [], []
        for target in self.targets:
            if target.suffix:
                domains.append(target.suffix[1:])
            elif target.network and target.network.num_addresses > 1:
                ranges.append(str(target.network))
            else:
                names.append(target.name or str(target.network.network_address))
        return list(dict.fromkeys(names)), list(dict.fromkeys(ranges)), list(dict.fromkeys(domains))

    def pages(self, host: str) -> list[str]:
        """Pages of a host to visit even when nothing links to them."""
        pages = [t.text for t in self.targets if t.is_page] + [c["url"] for c in self.data["credentials"]]
        return [url for url in dict.fromkeys(pages) if (urlsplit(url).hostname or "").lower() == host and not self.excludes_url(url)]

    def blocked_names(self) -> list[str]:
        """Names out of scope as a whole, *.name included."""
        return [e.name or f"*{e.suffix}" for e in self.exclusions if (e.name or e.suffix) and not e.port and not e.path]

    def excluded_networks(self) -> list[str]:
        return [str(e.network) for e in self.exclusions if e.network]

    def why_excluded(self, host: str, addresses=()) -> str | None:
        """Why a host may not be contacted, or None."""
        host = host.lower().rstrip(".")
        for rule in self.exclusions:
            # app.example.com can be a target although *.example.com is not
            named = any(t.name == host for t in self.targets) and (rule.suffix or rule.network and rule.network.num_addresses > 1)
            if rule.covers_host(host) and not named:
                return f"{rule.text} is out of scope"
            for address in addresses:
                if rule.network and rule.covers_host(address):
                    return f"It leads to {address}, which is out of scope ({rule.text})"
        return None

    def excludes_url(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
        except ValueError:
            return False
        host = (parts.hostname or "").rstrip(".")
        if self.why_excluded(host):
            return True
        return any(rule.covers_url(host, port, _path(parts.path)) for rule in self.exclusions if rule.port or rule.path)

    def excluded_part(self, host: str) -> bool:
        """Whether a page of the host is out of scope. Tools with their own list of pages cannot avoid it."""
        return any(rule.path and (rule.name == host or rule.suffix and host.endswith(rule.suffix)) for rule in self.exclusions)

    def software(self) -> dict:
        """{name: version} of the known technologies whose exact version is given."""
        found = {}
        for item in self.data["technologies"]:
            match = re.match(r"(.+?)[\s/]+v?(\d+\.\d[\w.-]*)", item)
            if match:
                found[match[1].strip().lower()] = match[2]
        return found

    def database(self) -> str | None:
        """The database of the application, as sqlmap names it."""
        names = {"postgres": "PostgreSQL", "mysql": "MySQL", "mariadb": "MySQL", "sqlite": "SQLite", "oracle": "Oracle",
                 "sql server": "Microsoft SQL Server", "mssql": "Microsoft SQL Server"}
        text = " ".join(self.data["technologies"]).lower()
        known = {name for word, name in names.items() if word in text}
        return known.pop() if len(known) == 1 else None

    def in_scope_host(self, host: str) -> bool:
        """Whether a host, address or range is covered by a target."""
        host = host.lower().rstrip(".")
        network = _network(host)
        for target in self.targets:
            if target.network:
                if network and network.version == target.network.version and network.subnet_of(target.network):
                    return True
            elif target.suffix:
                if host == target.suffix[1:] or host.endswith(target.suffix):
                    return True
            elif target.name == host:
                return True
        return False

    def _forbidden_tool(self, command: str) -> str | None:
        for rule, pattern in _FORBIDDEN_TOOLS.items():
            if rule in self.rules and re.search(pattern, command, re.I):
                return rule
        return None

    def command_problem(self, command: str) -> str | None:
        """
        Why a command the AI proposes must not run, or None. Best-effort: it reads the hosts the command names,
        so a host hidden in a file or behind a variable is not seen.
        """
        if not self.defined:
            return None
        for token in hosts_in_command(command):
            if "://" in token:
                excluded = self.excludes_url(token)
                host = probe = (urlsplit(token).hostname or "").rstrip(".")
            else:
                host = token.split("/", 1)[0].split(":", 1)[0].strip("[]")
                probe = token.split(":", 1)[0]
                excluded = bool(self.why_excluded(host, [host] if _network(host) else ()))
            if excluded:
                return f"{token} is out of scope"
            if host and host.lower() not in _LOCAL and self.limited and not self.in_scope_host(probe):
                return f"{token} is not one of the targets in scope"
        rule = self._forbidden_tool(command)
        if rule:
            return f"{RULES[rule][0]} is forbidden by the scope"
        return None

    def report(self) -> dict:
        """What goes into report.json. Never a password, a cookie nor a token."""
        states = {(a.url, a.login): {"state": a.state, "reason": a.reason or a.doubt} for a in self.accounts}
        return {
            **public(self.data),
            "rules": [RULES[rule][0] for rule in self.data["rules"]],
            "credentials": [{"url": c["url"], "login": c["login"], "kind": c["kind"],
                             **states.get((c["url"], c["login"]), {"state": "unused", "reason": "Its host was not scanned"})}
                            for c in self.data["credentials"]],
            "skipped": [{"host": host, "reason": reason} for host, reason in self.skipped.items()],
        }

    @contextmanager
    def enforced(self):
        """
        While this runs, no HTTP request of this program reaches an address out of scope, whatever module sends it,
        redirects included. It is also here that a request gets the session of the account in use (core/login.py).
        """
        if not self.defined:
            yield
            return
        session = requests.Session
        send, next_url = session.send, session.get_redirect_target

        def guarded_send(this, request, **options):
            if self.excludes_url(request.url):
                raise OutOfScope(f"Out of scope: {request.url}", request=request)
            account = acting()
            account = account if account and account.covers(request.url) else None
            if account:
                account.sign(request)
            answer = send(this, request, **options)
            if account:
                account.remember(answer)
            return answer

        def guarded_next(this, answer):
            target = next_url(this, answer)
            return None if target and self.excludes_url(urljoin(answer.url, target)) else target

        session.send, session.get_redirect_target = guarded_send, guarded_next
        try:
            yield
        finally:
            session.send, session.get_redirect_target = send, next_url
