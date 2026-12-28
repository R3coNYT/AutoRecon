import json
import logging
import time

import pytest

import core.orchestrator as orchestrator
import main
from core import events
from core.logger import setup_logging
from core.utils_timer import step_timer
from test_cli import audit


@pytest.fixture
def seen():
    received = []
    events.subscribe(received.append)
    yield received
    events.subscribe(None)


def steps(seen, host):
    return [(e["name"], e["state"]) for e in seen if e["type"] == "step" and e["host"] == host]


def test_step_events(seen):
    with step_timer("Nmap scan x", host="x", step="Nmap"):
        pass
    with pytest.raises(ValueError):
        with step_timer("Masscan scan x", host="x", step="Masscan"):
            raise ValueError("bad output")
    with step_timer("HTTPX probing x", host="x", step="HTTPX") as step:
        step.fail("not installed")
    with step_timer("Full analysis for x"):
        pass
    assert seen == [
        {"type": "step", "host": "x", "name": "Nmap", "state": "running"},
        {"type": "step", "host": "x", "name": "Nmap", "state": "done"},
        {"type": "step", "host": "x", "name": "Masscan", "state": "running"},
        {"type": "step", "host": "x", "name": "Masscan", "state": "failed", "reason": "bad output"},
        {"type": "step", "host": "x", "name": "HTTPX", "state": "running"},
        {"type": "step", "host": "x", "name": "HTTPX", "state": "failed", "reason": "not installed"},
    ]


def test_a_broken_subscriber_does_not_break_the_scan():
    events.subscribe(lambda event: 1 / 0)
    try:
        events.emit("step")
    finally:
        events.subscribe(None)


def test_scan_events(offline, seen, tmp_path):
    audit("example.com", tmp_path)
    assert steps(seen, "example.com")[:2] == [("Subdomains", "running"), ("Subdomains", "done")]
    names = [name for name, state in steps(seen, "www.example.com") if state == "done"]
    assert names[:4] == ["theHarvester", "DNS audit", "Takeover check", "Masscan"]
    assert names[4:7] == ["Nmap", "Service checks", "Shodan"] and names[-1] == "CVE lookup"
    assert len(names) == len(set(names))
    done = [e for e in seen if e["type"] == "host_done"]
    assert {e["host"] for e in done} == {"example.com", "www.example.com"}
    assert done[0]["ports"] == 2 and done[0]["cves"] == 0
    assert set(done[0]["risk"]) >= {"score", "level"}


def test_nmap_error_is_a_failed_step(offline, seen, monkeypatch, tmp_path):
    monkeypatch.setattr(orchestrator, "nmap_service_scan",
                        lambda *a, **k: ("[nmap_error] nmap was not found\ndetails", tmp_path / "none.xml"))
    audit("203.0.113.10", tmp_path)
    assert {"type": "step", "host": "203.0.113.10", "name": "Nmap", "state": "failed",
            "reason": "nmap was not found"} in seen


def test_the_report_is_partial_until_the_end(offline, seen, tmp_path):
    partial = []

    def look(event):
        if event["type"] == "host_done":
            for _ in range(50):  # like the app: on Windows a file being replaced cannot be opened
                try:
                    text = (tmp_path / "report.json").read_text(encoding="utf-8")
                    break
                except PermissionError:
                    time.sleep(0.01)
            partial.append(json.loads(text))

    events.subscribe(look)
    audit("example.com", tmp_path, threads=2)
    assert [r["partial"] for r in partial] == [True, True]
    assert max(len(r["subdomains"]) for r in partial) == 2
    final = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert "partial" not in final and len(final["subdomains"]) == 2
    assert not list(tmp_path.glob("*.tmp"))


def test_failed_host_event(offline, seen, monkeypatch, tmp_path):
    def analyze(*args, **kwargs):
        raise RuntimeError("boom")
    monkeypatch.setattr(orchestrator, "_analyze_subdomain", analyze)
    audit("203.0.113.10", tmp_path)
    assert {"type": "host_failed", "host": "203.0.113.10", "reason": "boom"} in seen


def test_why_a_scan_ended_without_result(offline, seen, monkeypatch, tmp_path):
    audit("192.0.2.0/99", tmp_path)
    assert seen[-1] == {"type": "ended", "state": "failed", "reason": "Invalid network range: 192.0.2.0/99"}
    monkeypatch.setattr(orchestrator, "discover_hosts", lambda ranges: [])
    audit("192.0.2.0/30", tmp_path)
    assert seen[-1]["state"] == "no_hosts" and "192.0.2.0/30" in seen[-1]["reason"]


def test_main_returns_the_paths(offline, tmp_path):
    assert main.main(["-t", "example.com", "--output-dir", str(tmp_path)])["json"] == tmp_path / "report.json"


def test_no_console_handler_when_the_app_listens(seen, tmp_path):
    assert [type(h) for h in setup_logging("x", tmp_path).handlers] == [logging.FileHandler]
