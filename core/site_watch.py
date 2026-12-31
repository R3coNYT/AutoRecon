"""
Notices when a site falls during a scan. A check on a site that is down finds nothing, which must not look like a clean result:
the site can also start again by itself, so looking once at the end is not enough.
"""
import logging
import threading
import time

import requests

from core.crawler import UA

log = logging.getLogger("recon-audit")

REASON = "The site stopped answering during this part of the scan, so this check may have missed something"
EVERY = 4
PATIENCE = 60


def answers(url: str, timeout: int) -> bool:
    try:
        requests.get(url, timeout=timeout, headers=UA, stream=True, allow_redirects=False).close()
        return True
    except requests.RequestException:
        return False


class SiteWatch:
    """Asks for the page of a site from time to time while other checks run. Without an address, does nothing."""

    def __init__(self, url: str | None, timeout: int, checks: list):
        self.url, self.timeout, self.checks = url, timeout, checks
        self._since = len(checks)
        self._patience = PATIENCE
        self._fell = threading.Event()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)

    def __enter__(self):
        if self.url:
            self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()

    def _watch(self):
        missed = 0
        while not self._stop.wait(EVERY):
            # A single failure happens to every site
            missed = 0 if answers(self.url, self.timeout) else missed + 1
            if missed == 2:
                self._fell.set()

    def settle(self):
        """
        Called between two parts of the scan: doubts the checks since the last call if the site fell, and gives it a little
        time to start again before the next ones.
        """
        if not self.url:
            return
        end = time.monotonic() + self._patience
        while not (up := answers(self.url, self.timeout)) and time.monotonic() < end:
            time.sleep(min(EVERY, max(0, end - time.monotonic())))
        if not up:
            self._patience = 5  # already waited for once
        if not up or self._fell.is_set():
            log.warning("%s stopped answering: the last checks may have missed something", self.url)
            for check in self.checks[self._since:]:
                if check["state"] == "done":
                    check.update(state="partial", reason=REASON)
        self._fell.clear()
        self._since = len(self.checks)
