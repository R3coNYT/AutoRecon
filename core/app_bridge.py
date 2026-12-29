"""
Runs one scan, or one job of app_jobs.py, for the desktop app: python -m core.app_bridge,
from the engine folder.

stdin   first line: the request, as JSON
        then {"action": "stop"} to stop the scan. Closing stdin stops it too, so a scan
        never outlives the app.
stdout  one JSON event per line, and nothing else: started, step, log, host_done, host_failed,
        then finished. A process that ends without "finished" has crashed.
stderr  free text, useful only after a crash
"""
import json
import logging
import os
import re
import sys
import threading
import time
from pathlib import Path

from core import app_jobs

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"

NMAP_ENV = {"full": "FULL_NMAP_SCAN", "top200": "TOP_200_NMAP_SCAN", "custom": "CUSTOM_NMAP_SCAN"}
SECRETS = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "SHODAN_API_KEY")

# Options of the app → switch of main.py that turns each one off
SWITCHES = {
    "crawl": "--no-crawl",
    "xss": "--no-xss",
    "sqli": "--no-sqli",
    "dir_bruteforce": "--no-dir-bruteforce",
    "dns": "--no-dns-audit",
    "service_checks": "--no-service-checks",
    "takeover": "--no-takeover",
    "screenshot": "--no-screenshot",
    "shodan": "--no-shodan",
    "cloud_buckets": "--no-cloud-buckets",
    "param_discovery": "--no-param-discovery",
    "theharvester": "--no-theharvester",
    "jwt": "--no-jwt",
    "dom_xss": "--no-dom-xss",
    "nvd": "--no-nvd",
}

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


# ── Request ───────────────────────────────────────────────────────────────────

def validate_request(request: dict) -> dict:
    """Return the request with clean values, or raise ValueError."""
    from core.nmap_scan import split_custom_args
    from core.scan_prep import check_target, safe_name

    if not isinstance(request, dict) or request.get("action") != "scan":
        raise ValueError("Unknown request.")
    target = str(request.get("target", "")).strip()
    check_target(target)
    mode = request.get("nmapMode", "auto")
    if mode != "auto" and mode not in NMAP_ENV:
        raise ValueError(f"Unknown Nmap mode: {mode}")
    nmap_args = str(request.get("nmapArgs", "")).strip()
    if "\n" in nmap_args or "\r" in nmap_args:
        raise ValueError("Nmap arguments must be on one line.")
    try:
        split_custom_args(nmap_args)
    except ValueError as e:
        raise ValueError(f"Invalid Nmap arguments: {e}") from None
    options = request.get("options", {})
    if not isinstance(options, dict):
        raise ValueError("Invalid options.")
    return {
        "client": safe_name(str(request.get("client", "")).strip()),
        "target": target,
        "nmapMode": mode,
        "nmapArgs": nmap_args,
        "options": options,
    }


def _cli_args(request: dict, output_dir: Path, scope_file: Path = None) -> list:
    """Same values as the CLI menu."""
    args = ["-t", request["target"], "--threads", "16", "--crawl-depth", "2", "--max-pages", "150",
            "--output-dir", str(output_dir)]
    options = request["options"]
    args += [switch for key, switch in SWITCHES.items() if not options.get(key, True)]
    if options.get("pdf", True):
        args.append("--pdf")
    if scope_file:
        args += ["--scope", str(scope_file)]
    return args


def _set_nmap_mode(request: dict):
    """Override the mode of the .env for this process only."""
    names = {*NMAP_ENV.values(), "CUSTOM_NMAP_ARGS"}
    for key in [k for k in os.environ if k.upper() in names]:
        del os.environ[key]
    if request["nmapMode"] in NMAP_ENV:
        os.environ[NMAP_ENV[request["nmapMode"]]] = "true"
    os.environ["CUSTOM_NMAP_ARGS"] = request["nmapArgs"]


# ── Messages ──────────────────────────────────────────────────────────────────

class Channel:
    """Owns the real stdin and stdout. Whatever else is written to stdout becomes a log event."""

    def __init__(self):
        self._start = time.monotonic()
        self._lock = threading.Lock()
        self._muted = False
        self._out = os.dup(1)
        self._in = os.dup(0)
        self._pending = b""

        null = os.open(os.devnull, os.O_RDWR)
        os.dup2(null, 0)
        os.close(null)
        # At file descriptor level, so that external tools are captured too
        read_end, write_end = os.pipe()
        os.dup2(write_end, 1)
        os.close(write_end)
        self._reader = threading.Thread(target=self._capture, args=(read_end,), daemon=True)
        self._reader.start()

    def _capture(self, fd):
        with open(fd, encoding="utf-8", errors="replace", newline="") as stream:
            for line in stream:
                if line.endswith("\r"):
                    continue  # a frame of a spinner or progress bar, overwritten by the next one
                self.log("info", line)

    def read_line(self) -> bytes:
        """Next line sent by the app, or b"" once stdin is closed."""
        while b"\n" not in self._pending:
            try:
                chunk = os.read(self._in, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                return b""
            self._pending += chunk
        line, self._pending = self._pending.split(b"\n", 1)
        return line or b" "

    def _write(self, event: dict):
        data = json.dumps(event, default=str).encode("ascii") + b"\n"
        while data:
            data = data[os.write(self._out, data):]

    def send(self, event: dict):
        with self._lock:
            if self._muted:
                return
            if event["type"] == "started":
                self._start = time.monotonic()
            else:
                event = {**event, "at": round(time.monotonic() - self._start, 2)}
            try:
                self._write(event)
            except OSError:
                pass  # the app is gone: the closed stdin stops the scan

    def log(self, level: str, text: str):
        text = redact(_ANSI.sub("", text)).strip()
        if text.strip("━─═ "):
            self.send({"type": "log", "level": level, "text": text[:4000]})

    def mute(self):
        with self._lock:
            self._muted = True

    def finish(self, event: dict):
        """Send the last event, after what is still in the captured output."""
        try:
            sys.stdout.flush()
        except (OSError, ValueError):
            pass
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 1)
        self._reader.join(timeout=2)
        with self._lock:
            self._muted = True
            try:
                self._write({"type": "finished", "at": round(time.monotonic() - self._start, 2), **event})
            except OSError:
                pass


_passwords = set()  # of the accounts of the scope


def redact(text: str) -> str:
    keys = [os.environ.get(name, "").strip() for name in SECRETS]
    for secret in [*(key for key in keys if len(key) >= 8), *(password for password in _passwords if len(password) >= 5)]:
        text = text.replace(secret, "***")
    return text


class _LogHandler(logging.Handler):
    def __init__(self, channel: Channel):
        super().__init__(logging.INFO)
        self.channel = channel

    def emit(self, record):
        level = "error" if record.levelno >= logging.ERROR else \
            "warning" if record.levelno >= logging.WARNING else "info"
        try:
            self.channel.log(level, record.getMessage())
        except Exception:
            self.handleError(record)


# ── Stop ──────────────────────────────────────────────────────────────────────

def add_python_tools():
    """Tools installed by pip next to this Python (sqlmap, arjun) are found without activating it."""
    os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + str(Path(sys.executable).parent)


class Stopped(RuntimeError):
    pass


class Stopper:
    """Ends the scan with every process it started."""

    def __init__(self, channel: Channel):
        self.channel = channel
        self.stopping = False
        self.output_dir = None
        self._ending = threading.Lock()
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

    def watch(self):
        """Wait for a stop request, or for the app to close stdin."""
        while line := self.channel.read_line():
            try:
                if json.loads(line).get("action") == "stop":
                    break
            except (ValueError, AttributeError):
                continue
        self.channel.mute()
        self.stopping = True
        self.end({"state": "cancelled"})

    def end(self, event: dict):
        """Kill what is left, send the last event and exit. Only the first caller gets through."""
        self._ending.acquire()
        try:
            kill_children()
            if self.output_dir:
                (self.output_dir / "report.json.tmp").unlink(missing_ok=True)
        except Exception as e:
            print(f"Cleanup failed: {e}", file=sys.stderr, flush=True)
        self.channel.finish(event)
        os._exit(0)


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


# ── Scan ──────────────────────────────────────────────────────────────────────

class Outcome:
    """Follows the events to tell a scan that found nothing from a scan that failed."""

    def __init__(self, channel: Channel):
        self.channel = channel
        self.done = set()
        self.errors = {}
        self.ended = None

    def receive(self, event: dict):
        kind = event["type"]
        if kind == "ended":
            self.ended = {"state": event["state"], "reason": event["reason"]}
            return
        if kind == "host_done":
            self.done.add(event["host"])
        elif kind == "host_failed" or (kind == "step" and event["name"] == "Nmap" and event["state"] == "failed"):
            self.errors[event["host"]] = event["reason"]
        if "reason" in event:
            event = {**event, "reason": redact(event["reason"])}
        self.channel.send(event)

    def result(self, paths) -> dict:
        if self.ended:
            return self.ended
        files = {key: str(paths[key]) if paths and paths.get(key) and Path(paths[key]).exists() else None
                 for key in ("json", "pdf")}
        if paths and paths.get("ai"):
            return {"state": "completed", **files}
        if not self.done - self.errors.keys():
            reason = next(iter(self.errors.values()), "No host was analysed.")
            return {"state": "failed", "reason": redact(reason), **files}
        return {"state": "completed", **files}


def _scan(request: dict, channel: Channel, stopper: Stopper, prepare) -> dict:
    from core import events, scope
    from core.engine import scan_lock
    from core.scan_prep import prepare_output_dir

    request = validate_request(request)
    # Before anything else: a scope that cannot be read stops the scan
    limits = scope.load(request["client"], request["target"])
    _passwords.update(account["password"] for account in (limits or {}).get("credentials", []))
    with scan_lock():
        import main as cli  # loads the .env
        if prepare:
            prepare()
        _set_nmap_mode(request)
        output_dir = prepare_output_dir(RESULTS_DIR / request["client"], request["target"])
        stopper.output_dir = output_dir
        ai = cli.ai_enabled()
        channel.send({"type": "started", "request": request, "outputDir": str(output_dir), "ai": ai})
        outcome = Outcome(channel)
        events.subscribe(outcome.receive)
        logging.getLogger().addHandler(_LogHandler(channel))
        return outcome.result(cli.main(
            _cli_args(request, output_dir, scope.file_of(request["client"], request["target"]) if limits else None)))


def main(prepare=None):
    os.chdir(ROOT)
    add_python_tools()
    os.environ["TQDM_DISABLE"] = "1"
    os.environ["PYTHONIOENCODING"] = "utf-8"

    channel = Channel()
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    line = channel.read_line()
    if not line:
        os._exit(0)
    stopper = Stopper(channel)
    threading.Thread(target=stopper.watch, daemon=True).start()
    try:
        request = json.loads(line)
        action = request.get("action") if isinstance(request, dict) else None
        if action in app_jobs.JOBS:
            channel.send({"type": "started", "request": request})
            app_jobs.JOBS[action](request, lambda text: channel.log("info", text))
            result = {"state": "completed"}
        else:
            result = _scan(request, channel, stopper, prepare)
    except BaseException as e:
        if not stopper.stopping:
            import traceback
            traceback.print_exc()
        result = {"state": "failed", "reason": redact(str(e) or type(e).__name__)}
    stopper.end(result)


if __name__ == "__main__":
    main()
