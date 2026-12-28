"""
Version and lock of the engine, which the CLI and the desktop app share.

Several scans may run together, but an update excludes scans and scans exclude an update.
The locks belong to the operating system: they disappear with their process, even after a crash.
"""
import os
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK_DIR = ROOT / ".locks"


class EngineBusy(RuntimeError):
    pass


def engine_version() -> str:
    return (ROOT / "core" / "VERSION").read_text(encoding="utf-8").strip()


if os.name == "nt":
    import msvcrt

    def _lock(file):
        msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
else:
    import fcntl

    def _lock(file):
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _acquire(path: Path):
    """Open and lock path. Returns None when someone else holds it."""
    file = open(path, "a+b")
    file.seek(0)
    # Checking a lock takes it for an instant, so a single refusal proves nothing
    for _ in range(10):
        try:
            _lock(file)
            return file
        except OSError:
            time.sleep(0.03)
    file.close()
    return None


def _is_held(path: Path) -> bool:
    try:
        file = _acquire(path) if path.exists() else False
    except OSError:
        return False
    if file:
        file.close()
    return file is None


@contextmanager
def scan_lock():
    """Held while the engine is in use. Raises EngineBusy during an update."""
    path = LOCK_DIR / f"scan-{os.getpid()}-{uuid.uuid4().hex}.lock"
    try:
        LOCK_DIR.mkdir(exist_ok=True)
        file = _acquire(path)
    except OSError:
        file = None  # read-only install: nobody can update it from this account either
    try:
        if _is_held(LOCK_DIR / "update.lock"):
            raise EngineBusy("The AutoRecon engine is being updated. Try again in a moment.")
        yield
    finally:
        if file:
            file.close()
            path.unlink(missing_ok=True)


@contextmanager
def update_lock(folder: Path = None):
    """Held while the engine is replaced. Raises EngineBusy if it is in use."""
    folder = folder or LOCK_DIR
    folder.mkdir(exist_ok=True)
    file = _acquire(folder / "update.lock")
    if file is None:
        raise EngineBusy("The AutoRecon engine is already being updated.")
    try:
        for scan in folder.glob("scan-*.lock"):
            if _is_held(scan):
                raise EngineBusy("A scan is running. Update the engine once it ends.")
            scan.unlink(missing_ok=True)
        yield
    finally:
        file.close()
