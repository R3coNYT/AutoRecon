import time
from contextlib import contextmanager
from contextvars import ContextVar
import logging

from core import events
from core.tools import missing_tool

log = logging.getLogger("recon-audit")


# Steps of the host that this thread analyses, for its report. Set by the scan.
checks: ContextVar = ContextVar("checks", default=None)


class _Step:
    reason = None
    limit = None
    skipped = None

    def fail(self, reason):
        """Report the step as failed although it raised nothing."""
        self.reason = str(reason)

    def partial(self, reason):
        """The step gave what it could, but did not check everything."""
        self.limit = str(reason)

    def skip(self, reason):
        """The step was not allowed to run."""
        self.skipped = str(reason)


@contextmanager
def step_timer(step_name: str, host=None, step=None):
    """Log how long a block takes. With host and step, also emit step events."""
    def emit(state, **data):
        if step:
            events.emit("step", host=host, name=step, state=state, **data)

    def record(state, reason=None):
        done = checks.get()
        if step and done is not None:
            done.append({"name": step, "state": state, "seconds": round(time.time() - start, 1),
                         **({"reason": reason} if reason else {})})

    current = _Step()
    start = time.time()
    log.info("▶ %s started...", step_name)
    emit("running")
    try:
        yield current
    except BaseException as e:
        record("failed", str(e) or type(e).__name__)
        emit("failed", reason=str(e) or type(e).__name__)
        raise
    elapsed = round(time.time() - start, 2)
    log.info("✔ %s finished in %ss", step_name, elapsed)
    if current.reason is None:
        # The checks return nothing when their tool is missing, which must not look like a clean result
        tool = step and not current.skipped and missing_tool(step)
        skipped = current.skipped or tool and f"{tool} is not installed"
        if skipped:
            record("skipped", skipped)
            emit("skipped", reason=skipped)
        elif current.limit:
            record("partial", current.limit)
            emit("done")
        else:
            record("done")
            emit("done")
    else:
        record("failed", current.reason)
        emit("failed", reason=current.reason)
