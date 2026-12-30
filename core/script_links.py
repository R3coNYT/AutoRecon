"""
Addresses that only the scripts of a site know. A site made with Angular, React or Vue has almost no link in its pages: without
its scripts, a scan sees one page and tests nothing.
"""
import logging
import re
from collections import Counter
from urllib.parse import parse_qsl, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from core.crawler import KEPT_HTML, MAX_PAGE_BYTES, UA, normalize
from core.login import risky

log = logging.getLogger("recon-audit")

MAX_ADDRESSES = 150
MAX_ROUTES, MAX_NAMES = 60, 6

# "/api/users", './go?to=x' or `${host}/search?q=${text}`
_HOLE = r"\$\{[^{}]{1,80}\}"
_TEXT = re.compile(rf"""(["'`])((?:{_HOLE})?\.{{0,2}}/(?![/*])(?:[\w\-./?=&%~:,+@#]|{_HOLE})*)\1""")
_STATIC = re.compile(r"\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp[34]|webm|html?)$", re.I)
# A link asks for a page. An address found in a script may instead do something, and nothing says with which method
_ACTS = re.compile(r"(?:^|[/_.-]|(?<=[a-z]))(?:add|apply|change|create|edit|erase|insert|mint|new|post|put|register|save|set|submit|"
                   r"subscribe|update|upload|verify|write)(?=$|[/_.?-]|[A-Z])", re.I)
# How the usual frameworks read a parameter of the address
_NAMES = re.compile(r"""(?:queryParams|\$route\.query|router\.query)\??\.(\w+)|(?:queryParamMap|[sS]earchParams)\.get\(\s*["'`](\w+)["'`]""")
_NOT_NAMES = {"subscribe", "pipe", "map", "get", "forEach", "value", "length"}


def addresses(scripts: dict) -> list[str]:
    """Paths written in the scripts, in the order they appear: "/api/users", "/search?q=1"."""
    found = {}
    for content in scripts.values():
        for match in _TEXT.finditer(content):
            text = re.sub(rf"^{_HOLE}", "", match[2])
            path, mark, query = text.partition("?")
            if re.search(_HOLE, path) or "#" in path or len(path) < 2 or _STATIC.search(path):
                continue
            # "?q=" is completed by the script with what the visitor types
            query = "&".join(f"{name}={re.sub(_HOLE, '', value) or 1}" for name, equal, value in
                             (part.partition("=") for part in query.split("&")) if name and equal and not re.search(_HOLE, name))
            found.setdefault(path + (f"?{query}" if query else ""))
    return list(found)


def parameters(scripts: dict) -> list[str]:
    """Names of the parameters that the scripts read in the address, the most used first."""
    names = Counter(name for content in scripts.values() for pair in _NAMES.findall(content) for name in pair if name)
    return [name for name, _ in names.most_common() if name not in _NOT_NAMES][:MAX_NAMES]


def explore(site: str, scripts: dict, timeout: int, known=(), skip=None) -> dict:
    """
    Ask for the addresses of the scripts, only to read them. known: addresses already visited. skip(url): must not be asked for.

    Returns:
      pages    other HTML pages, like those of crawl_site
      files    other answers, such as those of an API
      targets  addresses with parameters that answered, to test
      routes   screens that the scripts show without asking the server, with the parameters they may read
    """
    result = {"pages": [], "files": [], "targets": [], "routes": []}
    known, asked, shapes = set(known), set(), set()
    try:
        # What the server gives for a screen that only the scripts know
        usual = {requests.get(urljoin(site, path), timeout=timeout, headers=UA).content for path in ("/", "/autorecon-no-such-page")}
    except requests.RequestException:
        return result
    paths, names = addresses(scripts), parameters(scripts)
    by_hash = any("/#/" in content for content in scripts.values())
    routes = []
    for path in paths:
        url = normalize(urljoin(site, path))
        if url in asked or urlsplit(url).netloc != urlsplit(site).netloc or risky(url) or _ACTS.search(urlsplit(url).path) or skip and skip(url):
            continue
        if len(asked) >= MAX_ADDRESSES:
            log.info("Only the first %d addresses of the scripts of %s were asked for", MAX_ADDRESSES, site)
            break
        asked.add(url)
        try:
            with requests.get(url, timeout=timeout, headers=UA, stream=True, allow_redirects=False) as answer:
                body = answer.raw.read(MAX_PAGE_BYTES, decode_content=True) or b""
                kind = answer.headers.get("Content-Type", "").split(";")[0].strip().lower()
        except (requests.RequestException, OSError, ValueError):
            continue
        if body in usual:
            routes.append(urlsplit(url).path)
            continue
        # Refused or unknown. An error of the server, on the other hand, is worth a test
        if answer.status_code in (401, 403, 404, 405):
            continue
        # Scripts often write the same address several times, with other values
        shape = (urlsplit(url).path, *sorted(name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)))
        if len(shape) > 1 and shape not in shapes:
            shapes.add(shape)
            result["targets"].append({"url": url})
        if answer.status_code >= 400 or url in known:
            continue
        entry = {"url": url, "status": answer.status_code, "found": "script", "len": len(body)}
        if answer.is_redirect:
            result["files"].append({**entry, "redirects_to": urljoin(url, answer.headers["Location"])})
        elif "html" in kind:
            soup = BeautifulSoup(body, "html.parser")
            title = " ".join(soup.title.get_text().split())[:200] if soup.title else ""
            result["pages"].append({**entry, "title": title, "html": body[:KEPT_HTML].decode(soup.original_encoding or "utf-8", "replace")})
        else:
            result["files"].append({**entry, "type": kind})
    if names:
        query = "&".join(f"{name}=1" for name in names)
        # The home page first: it is also what most sites show for a screen that they do not know
        result["routes"] = [urljoin(site, f"{'/#' if by_hash else ''}{path}?{query}") for path in dict.fromkeys(["/", *routes])][:MAX_ROUTES]
    return result
