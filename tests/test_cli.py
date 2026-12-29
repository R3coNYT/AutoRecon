"""What the CLI does today. These tests were written before the engine was changed for the desktop app."""
import json
import logging
import zipfile
from pathlib import Path

import pytest

import AutoRecon
import core.orchestrator as orchestrator
import main
from core import scope as scopes
from core.logger import TqdmLoggingHandler, setup_logging
from core.utils_timer import step_timer


class Answers:
    """Replaces questionary: each prompt returns the next answer."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.questions = []

    def __getattr__(self, kind):
        def prompt(message="", **_):
            self.questions.append(message)
            value = None if kind == "press_any_key_to_continue" else self.answers.pop(0)
            return type("Prompt", (), {"ask": staticmethod(lambda: value)})
        return prompt


def audit(target, out, **options):
    defaults = dict(threads=2, crawl_depth=1, max_pages=5, timeout=1, use_nvd=True, do_crawl=True,
                    generate_pdf=False, write_json=True, output_dir=str(out))
    return orchestrator.run_audit(target, **{**defaults, **options})


# ── Menu ──────────────────────────────────────────────────────────────────────

@pytest.fixture
def menu(monkeypatch, tmp_path):
    client = tmp_path / "acme"
    client.mkdir()
    calls = []
    monkeypatch.setattr(AutoRecon, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(scopes, "FOLDER", tmp_path / "scopes")
    monkeypatch.setattr(AutoRecon, "select_or_create_client_folder", lambda base: client)
    monkeypatch.setattr(AutoRecon, "draw_header", lambda: None)
    monkeypatch.setattr(AutoRecon, "loading", lambda *a: None)
    monkeypatch.setattr(AutoRecon, "recon_main", calls.append)
    monkeypatch.setattr(AutoRecon, "resolve_nmap_mode_from_env", lambda: ("auto", ""))
    return client, calls


def test_new_target(menu, monkeypatch):
    client, calls = menu
    monkeypatch.setattr(AutoRecon, "questionary", Answers("192.168.1.0/24", False, False))
    AutoRecon.handle_recon()
    out = client / "192.168.1.0_24"
    assert (out / "target.txt").read_text(encoding="utf-8") == "192.168.1.0/24"
    assert not (out / "backup").exists()
    assert calls == [["-t", "192.168.1.0/24", "--threads", "16", "--crawl-depth", "2",
                      "--max-pages", "150", "--pdf", "--output-dir", str(out)]]


def test_scanning_again_archives_the_previous_scan(menu, monkeypatch):
    client, calls = menu
    out = client / "example.com"
    (out / "nmap").mkdir(parents=True)
    (out / "nmap" / "a.txt").write_text("old")
    (out / "report.json").write_text("{}")
    (out / "target.txt").write_text("example.com")
    (out / "backup").mkdir()
    (out / "backup" / "older.zip").write_text("keep")
    monkeypatch.setattr(AutoRecon, "questionary", Answers("example.com", False, True))
    AutoRecon.handle_recon()
    assert sorted(p.name for p in out.iterdir()) == ["backup", "target.txt"]
    archive = next((out / "backup").glob("example.com_*.zip"))
    assert {"report.json", "target.txt", "nmap/a.txt"} <= set(zipfile.ZipFile(archive).namelist())
    assert (out / "backup" / "older.zip").read_text() == "keep"
    assert calls[0][-1] == "--full"


def test_ai_settings(monkeypatch, tmp_path):
    from core import ai_providers, settings
    monkeypatch.setattr(AutoRecon, "BASE_DIR", tmp_path)
    monkeypatch.setattr(settings, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(AutoRecon, "_reload_env", lambda file: None)
    monkeypatch.setattr(ai_providers, "list_models", lambda provider, key: [{"id": "claude-new", "name": "Claude New"}])
    claude = ai_providers.PROVIDERS["claude"]
    prompts = Answers(("use", claude), ("key", claude), " bad key", ("key", claude), "sk-example",
                      ("model", claude), "claude-new", ("ai", None), False, ("ai", None), True, "back")
    prompts.Choice = lambda title, value: value
    monkeypatch.setattr(AutoRecon, "questionary", prompts)
    AutoRecon.handle_ai_config()
    assert prompts.answers == []
    now = settings.read_settings()
    assert (now["ai"], now["aiProvider"], now["claudeKey"], now["claudeModel"]) == (True, "claude", True, "claude-new")


def test_ai_scan_archive_is_named_ai(menu, monkeypatch):
    client, _ = menu
    (client / "example.com" / "ai_scan").mkdir(parents=True)
    monkeypatch.setattr(AutoRecon, "questionary", Answers("example.com", False, False))
    AutoRecon.handle_recon()
    assert list((client / "example.com" / "backup").glob("ai_example.com_*.zip"))


def test_the_scope_is_written_in_an_editor_and_given_to_the_scan(menu, monkeypatch):
    client, calls = menu
    shown = []

    def editor(file):
        shown.append(file.read_text(encoding="utf-8"))
        text = "Targets\nhttps://example.com/app # login: demo / password: hunter2-x\nForbidden\nDoS\n" if len(shown) == 1 else \
            shown[-1] + "Load tests\n"
        file.write_text(text, encoding="utf-8")
        return True
    monkeypatch.setattr(AutoRecon, "_open_editor", editor)
    for _ in range(2):
        monkeypatch.setattr(AutoRecon, "questionary", Answers("➕ Add a target", "example.com", True, False)
                            if shown else Answers("example.com", True, False))
        AutoRecon.handle_recon()
    file = scopes.file_of("acme", "example.com")
    assert calls[1][-2:] == ["--scope", str(file)]
    saved = scopes.load("acme", "example.com")
    assert saved["rules"] == ["dos", "load"] and saved["credentials"][0]["password"] == "hunter2-x"
    assert "hunter2-x" not in shown[1] and "(saved)" in shown[1]


def test_invalid_target_goes_back_to_the_menu(menu, monkeypatch):
    client, calls = menu
    (client.parent / "other").mkdir()
    monkeypatch.setattr(AutoRecon, "questionary", Answers(".."))
    AutoRecon.handle_recon()
    assert calls == [] and (client.parent / "other").exists()


# ── Audit ─────────────────────────────────────────────────────────────────────

def test_domain_report(offline, tmp_path):
    result = audit("example.com", tmp_path)
    assert result == {"base_dir": tmp_path, "json": tmp_path / "report.json", "pdf": None, "ai": None}
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert list(report) == ["input_target", "is_ip", "reverse_dns", "generated_at", "subdomains"]
    assert list(report["subdomains"]) == ["example.com", "www.example.com"]
    host = report["subdomains"]["example.com"]
    assert [p["port"] for p in host["nmap_structured"]["open_ports"]] == [22, 80]
    assert len(host) == 39
    assert sorted(p.name for p in (tmp_path / "nmap").iterdir()) == [
        "nmap_example.com.json", "nmap_example.com.txt", "nmap_example.com.xml",
        "nmap_www.example.com.json", "nmap_www.example.com.txt", "nmap_www.example.com.xml"]


def test_ip_without_reverse_dns(offline, tmp_path):
    audit("203.0.113.10", tmp_path)
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["is_ip"] is True
    assert list(report["subdomains"]) == ["203.0.113.10"]
    assert (tmp_path / "nmap" / "nmap_203.0.113.10.json").exists()


def test_a_failing_host_does_not_stop_the_others(offline, monkeypatch, tmp_path, caplog):
    real = orchestrator._analyze_subdomain

    def analyze(sub, *args, **kwargs):
        if sub == "example.com":
            raise RuntimeError("boom")
        return real(sub, *args, **kwargs)

    monkeypatch.setattr(orchestrator, "_analyze_subdomain", analyze)
    audit("example.com", tmp_path)
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert list(report["subdomains"]) == ["www.example.com"]
    assert "Error analyzing example.com: boom" in caplog.text


def test_empty_or_invalid_range_writes_no_report(offline, monkeypatch, tmp_path):
    assert audit("192.0.2.0/99", tmp_path) is None
    monkeypatch.setattr(orchestrator, "discover_hosts", lambda ranges: [])
    assert audit("192.0.2.0/30", tmp_path) is None
    assert not (tmp_path / "report.json").exists()


def test_main_writes_the_report(offline, tmp_path):
    main.main(["-t", "example.com", "--output-dir", str(tmp_path)])
    assert (tmp_path / "report.json").exists()
    assert "Done. Results:" in (tmp_path / "logs" / "recon.log").read_text(encoding="utf-8")


# ── Logs ──────────────────────────────────────────────────────────────────────

def test_step_timer_logs(caplog):
    caplog.set_level(logging.INFO, "recon-audit")
    with step_timer("Nmap scan x"):
        pass
    assert caplog.messages[0] == "▶ Nmap scan x started..."
    assert caplog.messages[1].startswith("✔ Nmap scan x finished in ")
    caplog.clear()
    with pytest.raises(ValueError):
        with step_timer("Nmap scan x"):
            raise ValueError
    assert caplog.messages == ["▶ Nmap scan x started..."]


def test_logs_go_to_the_console_and_the_file(tmp_path):
    log = setup_logging("x", tmp_path)
    assert [type(h) for h in log.handlers] == [TqdmLoggingHandler, logging.FileHandler]


# ── Plugins ───────────────────────────────────────────────────────────────────

def load(name):
    from core.plugin_loader import load_plugins
    return next(p for p in load_plugins() if p.name == name)


class Console:
    def __init__(self):
        self.lines = []

    def print(self, *parts, **_):
        self.lines.append(" ".join(map(str, parts)))


def test_ping_menu(monkeypatch):
    plugin = load("Ping")
    commands = []

    class Process:
        stdout = ["Reply from 192.0.2.1\n"]

        def __init__(self, cmd, **_):
            commands.append(cmd)

        def wait(self):
            return 0

    monkeypatch.setattr("subprocess.Popen", Process)
    console = Console()
    plugin.run({"console": console, "questionary": Answers("192.0.2.1")})
    assert commands[0][0] == "ping" and commands[0][-1] == "192.0.2.1"
    assert "Reply from 192.0.2.1" in console.lines


def test_mapping_menu(monkeypatch, tmp_path):
    load("Mapping")
    import runner
    client = tmp_path / "acme"
    old = client / "192.0.2.0_24"
    old.mkdir(parents=True)
    (old / "old.txt").write_text("old")
    (old / "target.txt").write_text("192.0.2.0/24")
    done = []
    monkeypatch.setattr(runner, "select_or_create_client_folder", lambda base: client)
    monkeypatch.setattr(runner, "draw_header", lambda *a: None)
    monkeypatch.setattr(runner, "questionary", Answers("192.0.2.0_24"))
    monkeypatch.setattr(runner, "run_nmap_scan", lambda target, xml: xml.write_text(target))
    monkeypatch.setattr(runner, "parse_nmap_xml", lambda *a, **k: [])
    monkeypatch.setattr(runner, "parse_traceroutes", lambda *a: {})
    for name in ("print_asset_map", "compute_exposure_by_zone", "compute_criticality_matrix",
                 "simulate_attack_paths", "compute_global_score", "generate_outputs", "generate_html_map",
                 "generate_executive_report", "generate_pdf_report", "print_executive_summary"):
        monkeypatch.setattr(runner, name, lambda *a, _name=name: done.append(_name))
    runner.run_mapping(tmp_path, Path("plugins/mapping"))
    assert sorted(p.name for p in old.iterdir()) == ["nmap.xml", "target.txt"]
    assert (old / "nmap.xml").read_text() == "192.0.2.0/24"
    assert done[-1] == "print_executive_summary" and len(done) == 10
