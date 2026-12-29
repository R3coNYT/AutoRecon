"""Ends a scan with every tool it started. Used by the desktop app and by Ctrl+C in the CLI."""
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path


class Stopped(RuntimeError):
    pass


class StartedTools:
    """The programs that this process starts. Once `stopping` is set, it cannot start any other."""

    def __init__(self):
        self.stopping = False
        sys.addaudithook(self._guard)
        if sys.platform == "linux":
            # Adopt processes whose parent died, so that they are found below
            import ctypes
            ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER

    def _guard(self, event, _args):
        # Scan threads keep going while their tools are being killed. They may neither start
        # another tool nor record the host as analysed.
        if self.stopping and event in ("subprocess.Popen", "os.system", "os.rename", "socket.connect"):
            raise Stopped("The scan was stopped.")


def kill_children(timeout=6.0):
    import psutil

    me = psutil.Process()
    deadline = time.monotonic() + timeout
    clean = 0
    # Look twice: a tool may have been starting during the first pass
    while clean < 2 and time.monotonic() < deadline:
        children = [c for c in me.children(recursive=True) if _name(c) != "conhost.exe"]
        clean = 0 if children else clean + 1
        for child in children:
            try:
                child.kill()
            except psutil.Error:
                pass
        if children:
            psutil.wait_procs(children, timeout=1)
        else:
            time.sleep(0.05)


def _name(process) -> str:
    try:
        return process.name().lower()
    except Exception:
        return ""


CTRL_C = 130  # exit code of a scan stopped by the user


def stop_on_ctrl_c(output_dir=None):
    """
    Ctrl+C ends this process at once. Without this, it waits for the scan threads, so for the end of the scan.
    Python tells the main thread, which cannot answer on Windows while it waits for the others: another thread
    listens to the signal instead.
    """
    tools = StartedTools()
    listen, notify = socket.socketpair()
    notify.setblocking(False)
    signal.signal(signal.SIGINT, lambda *_: None)
    signal.set_wakeup_fd(notify.fileno())

    def wait():
        with notify:  # keeps it open
            listen.recv(1)
            tools.stopping = True
            print("\nStopping the scan…", file=sys.stderr, flush=True)
            try:
                kill_children()
                if output_dir:
                    (Path(output_dir) / "report.json.tmp").unlink(missing_ok=True)
            finally:
                os._exit(CTRL_C)

    threading.Thread(target=wait, daemon=True).start()
