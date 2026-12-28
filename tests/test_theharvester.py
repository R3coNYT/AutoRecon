import json
import subprocess
from pathlib import Path

import pytest

from core import theharvester

BANNER = "****\n* theHarvester 4.11.1 *\n* author@tool.example *\n****\n"


@pytest.fixture
def harvest(monkeypatch):
    def run(output="", code=0, files=None):
        def fake(command, **_):
            for suffix, content in (files or {}).items():
                Path(command[command.index("-f") + 1] + suffix).write_text(content, encoding="utf-8")
            return subprocess.CompletedProcess(command, code, BANNER + output, "")
        monkeypatch.setattr(theharvester.shutil, "which", lambda name: name)
        monkeypatch.setattr(theharvester.subprocess, "run", fake)
        return theharvester.run_theharvester("a.example")
    return run


def test_a_refused_search_is_an_error_not_an_empty_result(harvest):
    refusal = "The following engines are not supported: {'x'}\n\n[!] Invalid source.\n"
    for code in (0, 1):
        found = harvest(refusal, code)
        assert "not supported" in found["error"] and found["emails"] == []


def test_the_author_of_the_tool_is_not_a_finding(harvest):
    found = harvest("contact@a.example\nwww.a.example\n")
    assert found["error"] is None and found["emails"] == ["contact@a.example"]
    assert "www.a.example" in found["subdomains"]


def test_names_are_separated_from_addresses(harvest):
    data = {"emails": ["b@a.example"], "hosts": ["www.a.example:192.0.2.1", "www.a.example:192.0.2.2", "a.example"]}
    found = harvest(files={".json": json.dumps(data)})
    assert found["subdomains"] == ["a.example", "www.a.example"] and found["emails"] == ["b@a.example"]


def test_only_asks_for_sources_that_still_exist():
    assert "bing" not in theharvester._SOURCES.split(",")
