"""Visit the pages of a site, from its links, sitemap and robots.txt."""
from collections import deque
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

UA = {"User-Agent": "ReconAudit/1.0"}
MAX_PAGE_BYTES = 5_000_000
KEPT_HTML = 500_000
# Links of these tags lead to other pages or documents
LINKS = {"a": "href", "area": "href", "iframe": "src", "frame": "src"}


def normalize(url: str) -> str:
    """The same address written in one way: no fragment, no default port, lower case host."""
    parts = urlsplit(url.strip())
    scheme, host = parts.scheme.lower(), (parts.hostname or "")
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    if port and port != {"http": 80, "https": 443}.get(scheme):
        host = f"{host}:{port}"
    return urlunsplit((scheme, host, parts.path or "/", parts.query, ""))


def _origin(url: str) -> str:
    return urlsplit(url).netloc


def crawl_site(base_url: str, depth: int, max_pages: int, timeout: int, seeds: dict = None, seen: set = None,
               skip=None) -> dict:
    """
    seeds: other addresses to visit, with where they come from ("sitemap", "robots.txt").
    seen: addresses already visited, shared between the web ports of a host.
    skip(url): true for an address that must not be asked for.

    Returns:
      pages        HTML pages: url, status, len, title, html, found (start, link, sitemap, robots.txt), from
      files        other answers: documents (type, len) and redirects to other sites (redirects_to)
      not_visited  addresses of the site left aside because of depth, max_pages or skip
    """
    seen = set() if seen is None else seen
    base = normalize(base_url)
    origin = _origin(base)
    pages, files, skipped = [], [], {}
    queue = deque([(base, 0, "start", None)])
    queued = {base}

    def add(url, level, found, source):
        try:
            url = normalize(url)
        except ValueError:
            return
        if urlsplit(url).scheme not in ("http", "https") or _origin(url) != origin or url in queued or url in seen:
            return
        if level > depth or (skip and skip(url)):
            skipped.setdefault(url)
            return
        queued.add(url)
        queue.append((url, level, found, source))

    for seed, found in (seeds or {}).items():
        add(seed, min(1, depth), found, None)

    while queue and len(pages) < max_pages:
        url, level, found, source = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        try:
            with requests.get(url, timeout=timeout, headers=UA, stream=True) as r:
                kind = r.headers.get("Content-Type", "").split(";")[0].strip().lower()
                size = r.headers.get("Content-Length", "")
                final = normalize(r.url)
                entry = {"url": final, "status": r.status_code, "found": found}
                if source:
                    entry["from"] = source
                if _origin(final) != origin:
                    # Another site: out of scope
                    files.append({**entry, "url": url, "status": r.history[0].status_code if r.history else r.status_code,
                                  "redirects_to": r.url})
                    continue
                if r.is_redirect:
                    # Not followed: it leads out of what may be tested
                    files.append({**entry, "redirects_to": urljoin(final, r.headers["Location"])})
                    continue
                if final != url:
                    if final in seen:
                        continue
                    seen.add(final)
                if "html" not in kind:
                    files.append({**entry, "type": kind, "len": int(size) if size.isdigit() else None})
                    continue
                body = b""
                for chunk in r.iter_content(65536):
                    body += chunk
                    if len(body) > MAX_PAGE_BYTES:
                        break
                encoding = r.encoding if "charset" in r.headers.get("Content-Type", "").lower() else None
        except (requests.RequestException, ValueError):
            continue

        soup = BeautifulSoup(body, "html.parser", from_encoding=encoding)
        title = " ".join(soup.title.get_text().split())[:200] if soup.title else ""
        pages.append({**entry, "len": len(body), "title": title,
                      "html": body[:KEPT_HTML].decode(soup.original_encoding or "utf-8", "replace")})
        for tag in soup.find_all(list(LINKS)):
            target = tag.get(LINKS[tag.name])
            if target:
                try:
                    add(urljoin(final, target), level + 1, "link", final)
                except ValueError:
                    continue

    left = [url for url, *_ in queue] + list(skipped)
    return {"pages": pages, "files": files,
            "not_visited": [url for url in dict.fromkeys(left) if url not in seen][:1000]}
