import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil
import pytest

from core.app_bridge import validate_request

ROOT = Path(__file__).resolve().parent.parent


def request(**changes):
    return {"action": "scan", "client": "acme", "target": "example.com", "nmapMode": "auto", "nmapArgs": "",
            "options": {"pdf": False}, **changes}


class Bridge:
    """The bridge in its own process, driven like the desktop app does."""

    def __init__(self, results, scenario):
        env = {**os.environ, "PYTHONPATH": str(ROOT / "tests")}
        self.process = subprocess.Popen(
            [sys.executable, str(ROOT / "tests" / "fake_engine.py"), str(results), scenario],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.lines = queue.Queue()
        self.events = []
        threading.Thread(target=self._read, daemon=True).start()
        self.errors = b""
        threading.Thread(target=self._read_errors, daemon=True).start()

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _read_errors(self):
        self.errors = self.process.stderr.read()

    def send(self, message):
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()

    def until(self, done, timeout=30):
        """Read events until done(event); every line must be JSON."""
        deadline = time.time() + timeout
        while True:
            line = self.lines.get(timeout=max(0.1, deadline - time.time()))
            if line is None:
                raise AssertionError(f"the bridge ended: {self.errors.decode(errors='replace')[-2000:]}")
            event = json.loads(line)
            self.events.append(event)
            if done(event):
                return event

    def finish(self):
        event = self.until(lambda e: e["type"] == "finished")
        assert self.lines.get(timeout=15) is None, "nothing may follow 'finished'"
        self.process.wait(timeout=15)
        return event

    def logs(self):
        return [e["text"] for e in self.events if e["type"] == "log"]


@pytest.fixture
def bridge(tmp_path):
    started = []

    def start(scenario="normal"):
        started.append(Bridge(tmp_path, scenario))
        return started[-1]

    yield start
    for b in started:
        if b.process.poll() is None:
            for child in psutil.Process(b.process.pid).children(recursive=True):
                child.kill()
            b.process.kill()


def wait_for(path, timeout=20):
    deadline = time.time() + timeout
    while not (path.exists() and path.read_text().strip()):
        assert time.time() < deadline, f"{path.name} never appeared"
        time.sleep(0.05)
    return [int(pid) for pid in path.read_text().split()]


def is_running(pid):
    try:
        return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


def assert_gone(pids):
    deadline = time.time() + 5
    while alive := [p for p in pids if is_running(p)]:
        assert time.time() < deadline, f"still running: {alive}"
        time.sleep(0.05)


# ── Scan ──────────────────────────────────────────────────────────────────────

def test_a_complete_scan(bridge, tmp_path):
    b = bridge()
    b.send(request())
    end = b.finish()
    out = tmp_path / "acme" / "example.com"
    assert b.events[0]["type"] == "started" and b.events[0]["outputDir"] == str(out)
    assert b.events[0]["request"]["target"] == "example.com"
    assert end["state"] == "completed" and end["json"] == str(out / "report.json") and end["pdf"] is None
    assert {e["host"] for e in b.events if e["type"] == "host_done"} == {"example.com", "www.example.com"}
    times = [e["at"] for e in b.events if e["type"] != "started"]
    assert all(isinstance(t, (int, float)) and t >= 0 for t in times)
    assert "partial" not in json.loads((out / "report.json").read_text())
    assert (out / "logs" / "recon.log").exists()


def test_everything_written_by_tools_becomes_a_log(bridge):
    b = bridge("noisy")
    b.send(request(target="203.0.113.10"))
    assert b.finish()["state"] == "completed"
    logs = b.logs()
    assert "[masscan_error] Bin not found" in logs
    assert "written by a tool" in logs
    assert "Shodan failed with key ***" in logs
    assert [t for t in logs if "Waiting..." in t] == ["OK Waiting..."]
    assert not any("━━" in text or "\x1b" in text or not text.strip() for text in logs)
    assert len([t for t in logs if t.startswith("▶ Masscan")]) == 1
    warning = next(e for e in b.events if e["type"] == "log" and "Shodan failed" in e["text"])
    assert warning["level"] == "warning"


def test_options_and_nmap_mode_of_the_request(bridge, tmp_path):
    b = bridge("env")
    b.send(request(nmapMode="custom", nmapArgs="-sV -p 1-100",
                   options={"pdf": True, "sqli": False, "dns": False, "crawl": True}))
    assert b.finish()["state"] in ("completed", "failed", "no_hosts")
    options = json.loads((tmp_path / "options.json").read_text())
    assert options["nmap_mode"] == "custom" and options["nmap_custom_args"] == "-sV -p 1-100"
    assert options["do_sqli"] is False and options["do_dns_audit"] is False
    assert options["do_crawl"] is True and options["do_xss"] is True and options["generate_pdf"] is True
    assert (options["threads"], options["max_pages"]) == (16, 150)


def test_the_scope_of_the_target_is_used_and_its_passwords_hidden(bridge, tmp_path):
    (tmp_path / "scopes" / "acme").mkdir(parents=True)
    account = {"url": "https://example.com/login", "login": "demo", "password": "secret-key-123456"}
    (tmp_path / "scopes" / "acme" / "example.com.json").write_text(json.dumps(
        {"client": "acme", "target": "example.com", "scope": {"targets": ["example.com"], "credentials": [account]}}))
    b = bridge("noisy")
    b.send(request())
    assert b.finish()["state"] == "completed"
    assert {e["host"] for e in b.events if e["type"] == "host_done"} == {"example.com"}
    assert "secret-key-123456" not in json.dumps(b.events)
    report = tmp_path / "acme" / "example.com" / "report.json"
    assert "secret-key-123456" not in report.read_text() and json.loads(report.read_text())["scope"]["targets"] == ["example.com"]


def test_a_damaged_scope_stops_the_scan(bridge, tmp_path):
    (tmp_path / "scopes" / "acme").mkdir(parents=True)
    (tmp_path / "scopes" / "acme" / "example.com.json").write_text("{")
    b = bridge()
    b.send(request())
    end = b.finish()
    assert end["state"] == "failed" and "scope" in end["reason"] and not (tmp_path / "acme").exists()


# ── Failures ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("scenario, reason", [("failing", "boom"), ("no-nmap", "nmap was not found")])
def test_a_scan_that_found_nothing_because_it_failed(bridge, scenario, reason):
    b = bridge(scenario)
    b.send(request(target="203.0.113.10"))
    end = b.finish()
    assert end["state"] == "failed" and reason in end["reason"]


def test_an_invalid_request_is_refused(bridge, tmp_path):
    b = bridge()
    b.send(request(target="--help"))
    end = b.finish()
    assert end["state"] == "failed" and "--help" in end["reason"]
    assert not (tmp_path / "acme").exists()


def test_a_crash_ends_the_stream_without_finished(bridge):
    b = bridge("crash")
    b.send(request())
    with pytest.raises(AssertionError, match="the bridge ended"):
        b.finish()
    assert b.process.wait(timeout=10) == 3


@pytest.mark.parametrize("changes", [
    {"target": ""}, {"target": "-iL"}, {"target": ".."}, {"target": "a b"}, {"target": "x;y"},
    {"target": "http://example.com"}, {"target": "192.0.2.0/99"}, {"client": ".."}, {"client": ""},
    {"nmapMode": "fast"}, {"nmapMode": "custom", "nmapArgs": '"open'}, {"nmapArgs": "a\nENABLE_AI=1"},
    {"options": []}, {"action": "delete"},
])
def test_refused_requests(changes):
    with pytest.raises(ValueError):
        validate_request(request(**changes))


@pytest.mark.parametrize("target", ["example.com", "192.0.2.1", "192.0.2.0/24", "2001:db8::1", "_dmarc.example.com",
                                    "localhost"])
def test_accepted_targets(target):
    assert validate_request(request(target=f" {target} "))["target"] == target


# ── Stop ──────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("how", ["stop", "app closed"])
def test_stop_kills_everything_and_keeps_finished_hosts(bridge, tmp_path, how):
    b = bridge("slow")
    b.send(request())
    b.until(lambda e: e["type"] == "host_done" and e["host"] == "example.com")
    pids = wait_for(tmp_path / "pids-www.example.com")
    assert all(psutil.pid_exists(p) for p in pids) and len(pids) == 2
    started = time.time()
    if how == "stop":
        b.send({"action": "stop"})
    else:
        b.process.stdin.close()
    assert b.finish()["state"] == "cancelled"
    assert time.time() - started < 8
    assert_gone(pids)
    assert not list(tmp_path.glob("nmap-started-*")), "no new step may start after a stop"
    report = json.loads((tmp_path / "acme" / "example.com" / "report.json").read_text())
    assert report["partial"] is True and list(report["subdomains"]) == ["example.com"]


# ── Jobs ──────────────────────────────────────────────────────────────────────

def add_plugin(folder, body):
    (folder / "demo").mkdir()
    (folder / "demo" / "manifest.json").write_text(json.dumps(
        {"name": "Demo", "entry": "demo.py", "class": "Plugin",
         "app": {"fields": [{"name": "target", "type": "target"}]}}))
    (folder / "demo" / "demo.py").write_text(
        f"import subprocess, sys, time\nclass Plugin:\n    def run_app(self, values, log):\n        {body}\n")


def job(target="example.com", **changes):
    return {"action": "plugin", "id": "demo", "values": {"target": target}, **changes}


def test_a_plugin_with_live_output(bridge, tmp_path):
    add_plugin(tmp_path, "log('to ' + values['target']); print('printed')")
    b = bridge("plugin")
    b.send(job())
    assert b.finish()["state"] == "completed"
    assert b.events[0]["type"] == "started"
    assert sorted(b.logs()) == ["printed", "to example.com"]


@pytest.mark.parametrize("changes, reason", [
    ({"values": {"target": "-t"}}, "not a valid"), ({"values": {}}, "not a valid"),
    ({"id": "../demo"}, "no longer exists"), ({}, "boom"),
])
def test_a_plugin_that_fails(bridge, tmp_path, changes, reason):
    add_plugin(tmp_path, "raise RuntimeError('boom')")
    b = bridge("plugin")
    b.send(job(**changes))
    end = b.finish()
    assert end["state"] == "failed" and reason in end["reason"]


def test_a_plugin_is_stopped_with_its_tools(bridge, tmp_path):
    pids = tmp_path / "pids"
    add_plugin(tmp_path, "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)']); "
                         f"open({str(pids)!r}, 'w').write(str(p.pid)); p.wait()")
    b = bridge("plugin")
    b.send(job())
    running = wait_for(pids)
    b.send({"action": "stop"})
    assert b.finish()["state"] == "cancelled"
    assert_gone(running)


@pytest.mark.parametrize("scenario, ai", [("ai", True), ("env", False)])
def test_the_app_knows_when_ai_runs_instead(bridge, scenario, ai):
    b = bridge(scenario)
    b.send(request())
    b.finish()
    assert b.events[0]["ai"] is ai
