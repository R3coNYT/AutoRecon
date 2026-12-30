"""Folders whose content the server lists to anyone."""
import logging
import re

import requests

from core.crawler import UA, normalize

log = logging.getLogger("recon-audit")

MAX_ASKED = 60
# Apache and nginx, Express, Python, Jetty and Tomcat
_LISTING = re.compile(r"<(title|h1)[^>]*>\s*(?:index of /|listing directory|directory listing for|directory: /|directory of /)", re.I)


def is_listing(html: str) -> bool:
    return bool(_LISTING.search((html or "")[:20000]))


def find_open_folders(pages: list, hits: list, timeout: int, skip=None) -> list:
    """pages: those of the crawl, already read. hits: other addresses that answered, to read now. Returns {url, files}."""
    texts = {page["url"]: page.get("html") or "" for page in pages}
    for url in list(dict.fromkeys(normalize(url) for url in hits))[:MAX_ASKED]:
        if url in texts or skip and skip(url):
            continue
        try:
            answer = requests.get(url, timeout=timeout, headers=UA)
            texts[url] = answer.text if answer.ok and "html" in answer.headers.get("Content-Type", "").lower() else ""
        except (requests.RequestException, ValueError):
            continue
    found = {}
    for url, html in texts.items():
        if is_listing(html):
            names = [re.sub(r"\s+", " ", name).strip() for name in re.findall(r'<a [^>]*href="(?![?/]?")[^"]*"[^>]*title="([^"]+)"', html, re.I)] or \
                    [name.strip() for name in re.findall(r'<a [^>]*href="(?![?/])[^"]*"[^>]*>([^<]+)</a>', html, re.I)]
            found.setdefault(url.rstrip("/"), {"url": url, "files": [name for name in names if name.strip(".")][:30]})
    return list(found.values())
