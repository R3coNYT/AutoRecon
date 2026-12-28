import importlib.util
import subprocess
from pathlib import Path

import pytest

from test_cli import load


def test_ping_without_menu(monkeypatch):
    spec = importlib.util.spec_from_file_location("ping_plugin", Path("plugins/ping/ping.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    ping = module.ping

    class Process:
        stdout = ["one\n", "two\n"]

        def __init__(self, cmd, **_):
            pass

        def wait(self):
            return 1

    monkeypatch.setattr(subprocess, "Popen", Process)
    lines = []
    assert ping("192.0.2.1", lines.append) == 1
    assert lines == ["one", "two"]
    for bad in ("-t", "", "a b"):
        with pytest.raises(ValueError):
            ping(bad, lines.append)


def test_mapping_without_menu(monkeypatch, tmp_path):
    load("Mapping")
    import runner
    monkeypatch.setattr(runner, "questionary", None)
    monkeypatch.setattr(runner, "draw_header", lambda *a: None)
    monkeypatch.setattr(runner, "run_nmap_scan", lambda target, xml: None)
    assert runner.map_target(tmp_path, "192.0.2.0/24", Path("plugins/mapping")) is None
    assert (tmp_path / "192.0.2.0_24" / "target.txt").read_text() == "192.0.2.0/24"
    with pytest.raises(ValueError):
        runner.map_target(tmp_path, "..", Path("plugins/mapping"))
    with pytest.raises(ValueError):
        runner.map_target(tmp_path, "-iL", Path("plugins/mapping"))


def test_a_host_cannot_add_code_to_the_map(monkeypatch, tmp_path):
    load("Mapping")
    from html_map import generate_html_map
    asset = {"ip": "10.0.0.1", "zone": "LAN", "classification": "</script><script>alert(1)</script>%EDGES%",
             "risk_score": 1, "services": [], "hostname": "<b>"}
    generate_html_map([asset], tmp_path, Path("plugins/mapping"), {}, {"items": [asset]}, [])
    page = (tmp_path / "topology.html").read_text("utf-8")
    assert "<script>alert(1)" not in page and "\\u003cscript\\u003ealert(1)" in page
    assert page.count("</script>") == Path("plugins/mapping/templates/topology_template.html").read_text(
        "utf-8").count("</script>")
