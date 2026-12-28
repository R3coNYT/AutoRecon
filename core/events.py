"""
Structured events about a running scan, for the desktop app.

Without a subscriber (the CLI), emitting does nothing.

Types:
  step         host, name, state (running | done | failed), reason when failed
  host_done    host, ports, cves, risk
  host_failed  host, reason
  ended        state (no_hosts | failed), reason: the scan stopped before analysing any host
"""
import logging

log = logging.getLogger("recon-audit")

_subscriber = None


def subscribe(callback):
    """Send every event to callback(dict), from any thread. None unsubscribes."""
    global _subscriber
    _subscriber = callback


def active() -> bool:
    return _subscriber is not None


def emit(event_type: str, **data):
    if _subscriber is None:
        return
    try:
        _subscriber({"type": event_type, **data})
    except Exception:
        log.debug("Event subscriber failed", exc_info=True)
