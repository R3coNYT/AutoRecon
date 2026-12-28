import time
from contextlib import contextmanager
import logging

from core import events

log = logging.getLogger("recon-audit")


class _Step:
    reason = None

    def fail(self, reason):
        """Report the step as failed although it raised nothing."""
        self.reason = str(reason)


@contextmanager
def step_timer(step_name: str, host=None, step=None):
    """Log how long a block takes. With host and step, also emit step events."""
    def emit(state, **data):
        if step:
            events.emit("step", host=host, name=step, state=state, **data)

    current = _Step()
    start = time.time()
    log.info("▶ %s started...", step_name)
    emit("running")
    try:
        yield current
    except BaseException as e:
        emit("failed", reason=str(e) or type(e).__name__)
        raise
    elapsed = round(time.time() - start, 2)
    log.info("✔ %s finished in %ss", step_name, elapsed)
    if current.reason is None:
        emit("done")
    else:
        emit("failed", reason=current.reason)
