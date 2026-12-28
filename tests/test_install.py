"""One engine for the CLI and the app: installed once, updated in place, never at the user's expense."""
import json
import os
import subprocess
import sys

import pytest

from core import engine, install

USER_FILES = {
    ".env": "SHODAN_API_KEY=mine\n",
    "results/acme/acme.example/report.json": "{}",
    "personalize_pdf/name.txt": "My company",
    "plugins/mine/plugin.py": "mine = True",
    "plugins/mapping/results/acme/map.json": "{}",
    "bin/httpx": "program",
    "wordlists/mine.txt": "admin",
}


def write(root, files):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")


def read(root, names):
    return {name: (root / name).read_text(encoding="utf-8") for name in names}


def make_engine(root, version, extra=None):
    write(root, {"core/orchestrator.py": f"version = {version!r}", "main.py": version, "requirements.txt": "a\n",
                 "plugins/ping/plugin.py": version, "personalize_pdf/name.txt": "Default", **(extra or {})})
    if version:
        write(root, {"core/VERSION": version})
    return root


@pytest.fixture
def new(tmp_path):
    return make_engine(tmp_path / "new", "1.2.0", {"core/added.py": "new", "requirements.txt": "a\nb\n"})


@pytest.fixture
def commands(monkeypatch):
    """Records what would run instead of running it. Creating the environment gives a fake Python."""
    calls = []

    def run(command, log, check=True):
        calls.append(command[1:3] if command[1] == "-m" else command)
        if command[2] == "venv":
            write(install.Path(command[3]).parent, {os.path.relpath(install.env_python(install.Path(command[3]).parent),
                                                                    install.Path(command[3]).parent): "python"})
        if fail and check and command[2] == "pip":
            if fail[0] is True or "--no-cache-dir" not in command:
                raise install.InstallError("No network" if fail[0] is True else fail[0])
        return 0
    fail = []
    calls_and_failure = type("Commands", (), {"calls": calls, "fail": fail})
    monkeypatch.setattr(install, "run_logged", run)
    monkeypatch.setattr(install, "_works", lambda python: python.is_file() and python.read_text() == "python")
    return calls_and_failure


def apply(source, root, program="app"):
    steps = []
    install.apply(source, root, program, steps.append, lambda _: None)
    return steps


def test_nothing_installed(tmp_path, new, commands):
    root = tmp_path / "engine"
    assert apply(new, root) == ["packages", "files"]
    assert (root / "core/added.py").exists()
    assert install.version(root) == (1, 2, 0)
    assert install.programs(root) == ["app"]
    assert (root / "autorecon_env/.requirements").read_text() == install.fingerprint(new / "requirements.txt")
    assert not (root / ".update").exists()


def test_the_second_program_reuses_the_engine(tmp_path, new, commands):
    root = tmp_path / "engine"
    apply(new, root, "cli")
    write(root, USER_FILES)
    code = os.stat(root / "main.py").st_mtime_ns
    commands.calls.clear()
    apply(new, root, "app")
    assert commands.calls == [] and os.stat(root / "main.py").st_mtime_ns == code
    assert install.programs(root) == ["cli", "app"]
    assert read(root, USER_FILES) == USER_FILES


@pytest.mark.parametrize("former", ["1.1.9", ""])
def test_an_older_engine_is_updated_in_place(tmp_path, new, commands, former):
    root = make_engine(tmp_path / "engine", former, {"core/removed.py": "old"})
    write(root, {**USER_FILES, "autorecon_env/Scripts/python.exe": "python", "autorecon_env/bin/python3": "python"})
    apply(new, root)
    assert (root / "main.py").read_text() == (root / "plugins/ping/plugin.py").read_text() == "1.2.0"
    assert not (root / "core/removed.py").exists()
    assert read(root, USER_FILES) == USER_FILES
    assert install.programs(root) == ["cli", "app"], "an engine without engine.json came with the CLI"
    assert commands.calls == [["-m", "pip"]], "the environment is completed, not made again"


def test_a_newer_engine_is_kept(tmp_path, new, commands):
    root = make_engine(tmp_path / "engine", "1.10.0")
    apply(new, root)
    assert install.version(root) == (1, 10, 0)
    assert (root / "main.py").read_text() == "1.10.0"


def test_a_broken_environment_is_made_again(tmp_path, new, commands):
    root = tmp_path / "engine"
    apply(new, root)
    install.env_python(root).write_text("its base Python is gone")
    commands.calls.clear()
    apply(new, root)
    assert [call[1] for call in commands.calls] == ["venv", "pip", "pip"]
    assert not (root / "autorecon_env.old").exists()


def test_packages_that_fail_leave_the_former_engine(tmp_path, new, commands):
    root = make_engine(tmp_path / "engine", "1.0.0")
    write(root, {"autorecon_env/Scripts/python.exe": "python", "autorecon_env/bin/python3": "python"})
    commands.fail.append(True)
    with pytest.raises(install.InstallError):
        apply(new, root)
    assert (root / "main.py").read_text() == "1.0.0"
    assert install.env_python(root).exists() and not (root / "autorecon_env/.requirements").exists()

    install.env_python(root).write_text("broken")
    with pytest.raises(install.InstallError):
        apply(new, root)
    assert install.env_python(root).read_text() == "broken", "the former environment comes back"


def test_an_unreadable_pip_cache_is_ignored(tmp_path, new, commands):
    commands.fail.append("Could not install packages due to an OSError: [Errno 13] Permission denied")
    apply(new, tmp_path / "engine")
    assert install.is_installed(tmp_path / "engine")


@pytest.mark.parametrize("crash", [False, True])
def test_an_interrupted_update_is_undone(tmp_path, new, commands, monkeypatch, crash):
    root = make_engine(tmp_path / "engine", "1.0.0", {"core/removed.py": "old"})
    before = read(root, map(str, install._files(root)))
    move, moves = os.replace, []

    def replace(source, target):
        moves.append(target)
        if len(moves) == 6:
            raise KeyboardInterrupt
        move(source, target)
    monkeypatch.setattr(install.os, "replace", replace)
    recover = install.recover
    if crash:  # nothing runs after a power cut
        monkeypatch.setattr(install, "recover", lambda root: None)
    with pytest.raises(KeyboardInterrupt):
        install.replace_code(new, root)
    monkeypatch.setattr(install.os, "replace", move)
    if crash:
        assert read(root, map(str, install._files(root))) != before
        recover(root)
    assert read(root, map(str, install._files(root))) == before


def test_no_update_during_a_scan(tmp_path, new, commands, monkeypatch):
    root = make_engine(tmp_path / "engine", "1.0.0")
    monkeypatch.setattr(engine, "LOCK_DIR", root / ".locks")
    with engine.scan_lock():
        with pytest.raises(engine.EngineBusy):
            apply(new, root)
    assert commands.calls == [] and (root / "main.py").read_text() == "1.0.0"


def test_removing_the_cli_leaves_the_app(tmp_path):
    root = make_engine(tmp_path, "1.0.0")
    install.register(root, "app")
    install.leave(root, "cli")
    assert install.programs(root) == ["app"]


def test_a_damaged_list_of_programs_never_forgets_the_cli(tmp_path):
    write(make_engine(tmp_path, "1.0.0"), {"engine.json": "{"})
    assert install.programs(tmp_path) == ["cli"]


def test_the_archive_is_complete_and_reproducible(tmp_path):
    script = engine.ROOT / "app/scripts/build_engine.py"
    if not (engine.ROOT / ".git").exists():
        pytest.skip("not a clone")
    first, second = (subprocess.run([sys.executable, script, tmp_path / name], capture_output=True, text=True,
                                    check=True).stdout for name in "ab")
    assert first == second
    import tarfile
    with tarfile.open(next((tmp_path / "a").iterdir())) as archive:
        names = archive.getnames()
    assert {"LICENSE", "core/VERSION", "core/app_bridge.py", "requirements.txt", "personalize_pdf/logo.png"} <= set(names)
    assert not [name for name in names if name.startswith(("app/", "tests/", "results/")) or name == ".env"]


def test_errors_reach_the_app_as_json(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("")
    result = subprocess.run([sys.executable, "-m", "core.install", "apply", "--json", "--to", blocker / "engine"],
                            cwd=engine.ROOT, capture_output=True, text=True)
    assert result.returncode == 1
    assert json.loads(result.stdout.splitlines()[-1])["type"] == "error"
