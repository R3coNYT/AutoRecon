"""
Cloud storage of a target: S3, Google Cloud, Azure and others.

A name proves nothing: "app-public" exists, and belongs to someone else. A storage space is only reported when
  - the site itself uses it: a link in a page, a script or a header, or the DNS of the host points to it
  - or its name was guessed and anyone can list it, and the list mentions the domain of the target
"""
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor

import requests

log = logging.getLogger("recon-audit")
UA = {"User-Agent": "ReconAudit/1.0"}
MAX_BYTES = 256 * 1024

_NAME = r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]"
# How each provider writes the address of a storage space: name first, or in the path
_REFERENCES = [
    ("s3", rf"({_NAME})\.(s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com)()"),
    ("s3", rf"()(s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com)/({_NAME})"),
    ("gcs", rf"({_NAME})\.(storage\.googleapis\.com)()"),
    ("gcs", rf"()(storage\.(?:googleapis|cloud\.google)\.com)/({_NAME})"),
    ("firebase", rf"()(firebasestorage\.googleapis\.com/v0/b)/({_NAME})"),
    ("azure", r"([a-z0-9]{3,24})\.(blob\.core\.windows\.net)()"),
    ("digitalocean", rf"({_NAME})\.([a-z]{{3}}\d\.(?:cdn\.)?digitaloceanspaces\.com)()"),
    ("backblaze", rf"({_NAME})\.(s3\.[a-z0-9-]+\.backblazeb2\.com)()"),
    ("scaleway", rf"({_NAME})\.(s3\.[a-z]{{2}}-[a-z]{{3}}\.scw\.cloud)()"),
    ("ovh", rf"({_NAME})\.(s3\.[a-z0-9-]+\.(?:io\.)?cloud\.ovh\.(?:net|us))()"),
    ("cloudflare", r"(pub-[0-9a-f]{32})\.(r2\.dev)()"),
]
_REFERENCES = [(provider, re.compile(r"(?<![a-z0-9._-])" + pattern, re.I)) for provider, pattern in _REFERENCES]

_GUESSES = {
    "s3": "https://{}.s3.amazonaws.com/",
    "gcs": "https://storage.googleapis.com/{}/",
    "digitalocean": "https://{}.fra1.digitaloceanspaces.com/",
}
_SUFFIXES = ["", "-backup", "-backups", "-data", "-assets", "-files", "-static", "-media", "-dev", "-prod", "-staging",
             "-logs", "-uploads", "-public", "-private", "-storage", "-archive"]
_LISTED = (b"<ListBucketResult", b"<EnumerationResults", b'"kind": "storage#objects"', b'"prefixes":')
_GONE = (b"NoSuchBucket", b"The specified bucket does not exist")

# "example" in example.co.uk, not "co"
_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "gouv", "ac", "edu", "asso"}


def owner_names(domain: str) -> tuple[str, str]:
    """("example", "example.com") for www.example.com. Empty for an IP address or a local name."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) < 2 or parts[-1].isdigit() or ":" in domain:
        return "", ""
    size = 3 if len(parts) > 2 and parts[-2] in _SECOND_LEVEL and len(parts[-1]) == 2 else 2
    return parts[-size], ".".join(parts[-size:])


def _candidates(domain: str) -> list[str]:
    """Names that the owner of the domain could have chosen. The rest of the name (app, www, api) belongs to nobody."""
    label, registered = owner_names(domain)
    if not label:
        return []
    names = [registered, registered.replace(".", "-"), *(label + suffix for suffix in _SUFFIXES)]
    sub = domain.lower().removesuffix(registered).strip(".").replace(".", "-")
    if sub and sub != "www":
        names += [f"{sub}-{label}", f"{label}-{sub}"]
    return [name for name in dict.fromkeys(names) if 3 <= len(name) <= 63]


def references(text: str) -> list[tuple[str, str, str]]:
    """(provider, name, address) of each storage space that a text mentions."""
    found = {}
    text = text.replace("\\/", "/")  # as JSON writes them
    for provider, pattern in _REFERENCES:
        for before, host, after in pattern.findall(text):
            host, name = host.lower(), before or after
            if before:
                url = f"https://{before.lower()}.{host}/"
            elif provider == "firebase":
                url = f"https://{host}/{after}/o"
            else:
                url = f"https://{host}/{after}/"
            found.setdefault(url, (provider, name, url))
    return list(found.values())


def _look(url: str, timeout: int) -> dict:
    """Whether anyone can list a storage space, and whether it still exists."""
    try:
        with requests.get(url, timeout=timeout, headers=UA, stream=True, allow_redirects=False) as answer:
            body = b""
            for chunk in answer.iter_content(65536):
                body += chunk
                if len(body) > MAX_BYTES:
                    break
            return {"status": answer.status_code, "body": body, "missing": any(sign in body for sign in _GONE),
                    "public": answer.status_code == 200 and any(sign in body for sign in _LISTED)}
    except requests.RequestException:
        return {"status": 0, "body": b"", "missing": False, "public": False}


def run_cloud_bucket_detection(target: str, texts: dict | None = None, timeout: int = 6, guess: bool = True,
                               guessed: set | None = None) -> list[dict]:
    """
    texts: what the site sends, by address (pages, scripts, headers), searched for storage spaces.
    guessed: domains whose names were already tried, shared between the hosts of a scan.

    Returns a list of {url, provider, bucket_name, public, missing, status, source, found_in, own}.
    source is "page_reference" or "enumeration". own tells whether the name or the content points to the target.
    """
    label, registered = owner_names(target)
    findings = {}

    used = {}
    for where, text in (texts or {}).items():
        for provider, name, url in references(text):
            used.setdefault(url, (provider, name, where))
    for url, (provider, name, where) in used.items():
        answer = _look(url, timeout)
        findings[url] = {
            "url": url, "provider": provider, "bucket_name": name, "public": answer["public"], "missing": answer["missing"],
            "status": answer["status"], "source": "page_reference", "found_in": where,
            "own": bool(label) and (label in name.lower() or registered.encode() in answer["body"]),
        }
        log.info("Storage used by %s: %s (public=%s)", target, url, answer["public"])

    if guess and registered and _first_time(registered, guessed):
        urls = [(provider, name, pattern.format(name)) for name in _candidates(target) for provider, pattern in _GUESSES.items()]
        with ThreadPoolExecutor(8) as pool:
            answers = pool.map(lambda item: _look(item[2], timeout), urls)
        for (provider, name, url), answer in zip(urls, answers):
            if not answer["public"] or url in findings:
                continue
            if registered.encode() not in answer["body"]:
                log.info("Storage %s is public but nothing links it to %s: left out", url, registered)
                continue
            findings[url] = {"url": url, "provider": provider, "bucket_name": name, "public": True, "missing": False,
                             "status": answer["status"], "source": "enumeration", "found_in": None, "own": True}
    return list(findings.values())


_lock = threading.Lock()


def _first_time(registered: str, guessed: set | None) -> bool:
    if guessed is None:
        return True
    with _lock:
        if registered in guessed:
            return False
        guessed.add(registered)
        return True
