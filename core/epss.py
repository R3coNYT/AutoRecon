"""
Probability that a CVE is used in attacks within 30 days, computed every day by FIRST (https://www.first.org/epss).
Only numbers of CVEs are sent, never anything about the target.
"""
import logging
import re
import threading

import requests

log = logging.getLogger("recon-audit")

_URL = "https://api.first.org/data/v1/epss"
_BATCH = 100
_known: dict = {}
_lock = threading.Lock()


def lookup(ids, timeout: int = 20) -> dict:
    """{CVE: probability from 0 to 1}, without the CVEs that have no score yet. Raises when the service does not answer."""
    ids = [cve for cve in dict.fromkeys(ids) if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(cve))]
    # Hosts of a target often run the same software
    with _lock:
        missing = [cve for cve in ids if cve not in _known]
        for start in range(0, len(missing), _BATCH):
            batch = missing[start:start + _BATCH]
            answer = requests.get(_URL, params={"cve": ",".join(batch), "limit": _BATCH}, headers={"User-Agent": "AutoRecon"}, timeout=timeout)
            answer.raise_for_status()
            scores = {row["cve"]: float(row["epss"]) for row in answer.json()["data"]}
            _known.update({cve: scores.get(cve) for cve in batch})
        return {cve: _known[cve] for cve in ids if _known[cve] is not None}


def add_scores(cves: list, problem=None):
    """Write the probability of each CVE under "epss". problem(reason): called when it could not be found."""
    if not cves:
        return
    try:
        scores = lookup(cve.get("id") for cve in cves)
    except (requests.RequestException, ValueError, KeyError, TypeError) as e:
        log.warning("EPSS did not answer: %s", type(e).__name__)
        if problem:
            problem("FIRST did not say which CVEs are the most used in attacks: they are sorted by CVSS")
        return
    for cve in cves:
        if cve.get("id") in scores:
            cve["epss"] = scores[cve["id"]]
