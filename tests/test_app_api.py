import json
import subprocess
import sys
from pathlib import Path

import pytest

from core import app_api, app_jobs, plugin_loader
from test_cli import load

ROOT = Path(__file__).resolve().parent.parent


def ask(line):
    done = subprocess.run([sys.executable, "-m", "core.app_api"], input=line, capture_output=True, cwd=ROOT)
    return json.loads(done.stdout)


def test_one_answer_per_request():
    assert [p["id"] for p in ask(b'{"action": "plugins"}\n')["ok"]] == ["mapping", "ping"]
    assert "error" in ask(b'{"action": "remove"}\n')
    assert "error" in ask(b"nonsense\n")


def test_scopes(monkeypatch, tmp_path):
    from core import scope
    monkeypatch.setattr(scope, "FOLDER", tmp_path)
    found = app_api.ACTIONS["parseScope"]({"text": "Targets\nhttps://a.example login: demo password: Example-1"})
    saved = app_api.ACTIONS["saveScope"]({"client": "Acme & co", "target": "a.example", "scope": found})
    assert saved == app_api.ACTIONS["scopes"]({}) and saved[0]["client"] == "Acme___co"
    assert saved[0]["scope"]["credentials"] == [{"url": "https://a.example", "login": "demo", "kind": "password"}]


def test_a_broken_plugin_does_not_hide_the_others(monkeypatch, tmp_path):
    for name, manifest in {
        "good": {"name": "Good", "app": {"fields": [{"name": "host", "type": "target"}, {"name": "note", "type": "x"}]}},
        "cli": {"name": "Only CLI"}, "odd": {"name": "Odd", "app": {"fields": [1]}},
        "sneaky": {"name": "Sneaky", "app": {"screen": "mapping", "fields": []}}, "list": [],
    }.items():
        (tmp_path / name).mkdir()
        (tmp_path / name / "manifest.json").write_text(json.dumps(manifest))
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "manifest.json").write_text("{")
    monkeypatch.setattr(plugin_loader, "PLUGINS_DIR", tmp_path)
    found = {p["id"]: p for p in app_api.list_plugins({})}
    assert found["good"]["form"] == {"action": "Run", "fields": [
        {"name": "host", "label": "host", "type": "target", "placeholder": ""},
        {"name": "note", "label": "note", "type": "text", "placeholder": ""}]}
    assert found["cli"]["form"] is None and found["cli"]["error"] is None
    assert found["sneaky"]["screen"] is None
    assert all(found[name]["error"] for name in ("broken", "odd", "list"))


@pytest.fixture
def maps(monkeypatch, tmp_path):
    from pypdf import PdfWriter

    def pdf(path, pages):
        path.parent.mkdir(parents=True, exist_ok=True)
        writer = PdfWriter()
        for _ in range(pages):
            writer.add_blank_page(100, 100)
        writer.write(path)
    monkeypatch.setattr(app_jobs, "MAPS", tmp_path / "maps")
    monkeypatch.setattr(app_api, "ROOT", tmp_path)
    done = tmp_path / "maps" / "acme" / "10.0.0.0_24"
    pdf(done / "executive_report.pdf", 1)
    (done / "topology.html").write_text("")
    (done / "inventory.json").write_text("[{}, {}]")
    (done / "target.txt").write_text("10.0.0.0/24")
    (tmp_path / "maps" / "acme" / "failed").mkdir()
    pdf(tmp_path / "results" / "acme" / "10.0.0.0_24" / "report.pdf", 2)
    pdf(tmp_path / "results" / "acme" / "a.example.com" / "report.pdf", 2)
    pdf(tmp_path / "results" / "other" / "b.example.com" / "report.pdf", 2)
    return tmp_path


def test_maps_and_their_reports(maps):
    [found] = app_api.list_maps()
    assert (found["id"], found["target"], found["hosts"]) == ("acme/10.0.0.0_24", "10.0.0.0/24", 2)
    assert found["reports"] == ["10.0.0.0_24", "a.example.com"] and found["attached"] == []


def test_a_map_is_added_to_a_report(maps):
    from pypdf import PdfReader
    [found] = app_api.attach_map({"map": "acme/10.0.0.0_24", "report": "a.example.com"})
    assert found["attached"] == ["a.example.com"]
    folder = maps / "results" / "acme" / "a.example.com"
    assert len(PdfReader(folder / "report.pdf").pages) > 2
    assert len(list(folder.glob("report.backup_*.pdf"))) == 1
    for wrong in ({"map": "../acme", "report": "a.example.com"},
                  {"map": "acme/10.0.0.0_24", "report": "../other/b.example.com"}):
        with pytest.raises(ValueError):
            app_api.attach_map(wrong)


def test_a_report_open_elsewhere_is_left_intact(maps, monkeypatch):
    load("Mapping")
    import pdf_merge
    folder = maps / "results" / "acme" / "a.example.com"
    before = (folder / "report.pdf").read_bytes()

    def locked(*_):
        raise PermissionError(13, "in use")
    monkeypatch.setattr(pdf_merge.os, "replace", locked)
    with pytest.raises(ValueError, match="open in another program"):
        app_api.attach_map({"map": "acme/10.0.0.0_24", "report": "a.example.com"})
    assert [p.name for p in folder.iterdir()] == ["report.pdf"]
    assert (folder / "report.pdf").read_bytes() == before


def test_a_map_is_replaced_only_on_request(maps, monkeypatch):
    load("Mapping")
    import runner
    calls = []
    monkeypatch.setattr(runner, "map_target", lambda *args: calls.append(args) or args[0])
    request = {"client": "acme", "target": "10.0.0.0/24"}
    with pytest.raises(app_jobs.JobError, match="already has a map"):
        app_jobs.run_map(request, print)
    assert calls == []
    app_jobs.run_map({**request, "replace": True}, print)
    app_jobs.run_map({**request, "target": "10.0.0.1"}, print)
    assert [args[1] for args in calls] == ["10.0.0.0/24", "10.0.0.1"]
    with pytest.raises(ValueError):
        app_jobs.run_map({**request, "target": "-iL"}, print)
