import re
import subprocess
import sys

import pytest

import main
from core import engine


@pytest.fixture(autouse=True)
def locks(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "LOCK_DIR", tmp_path / "locks")


def test_version():
    assert re.fullmatch(r"\d+\.\d+\.\d+", engine.engine_version())


def test_scans_may_overlap_but_not_with_an_update():
    with engine.scan_lock(), engine.scan_lock():
        with pytest.raises(engine.EngineBusy):
            with engine.update_lock():
                pass
    with engine.update_lock():
        for lock in (engine.scan_lock, engine.update_lock):
            with pytest.raises(engine.EngineBusy):
                with lock():
                    pass
    with engine.scan_lock():
        pass
    with engine.update_lock():
        pass


def test_a_dead_process_releases_its_lock():
    code = (f"import sys; sys.path.insert(0, {str(engine.ROOT)!r})\n"
            "from pathlib import Path\nfrom core import engine\n"
            f"engine.LOCK_DIR = Path({str(engine.LOCK_DIR)!r})\n"
            "with engine.scan_lock():\n    print('locked', flush=True)\n    sys.stdin.read()\n")
    process = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert process.stdout.readline().strip() == b"locked"
        with pytest.raises(engine.EngineBusy):
            with engine.update_lock():
                pass
    finally:
        process.kill()
        process.communicate()
    with engine.update_lock():
        pass


def test_a_read_only_engine_can_still_scan(monkeypatch, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("")
    monkeypatch.setattr(engine, "LOCK_DIR", blocker / "locks")
    with engine.scan_lock():
        pass


def test_main_holds_the_lock_and_refuses_during_an_update(offline, monkeypatch, tmp_path):
    def run_audit(**_):
        with pytest.raises(engine.EngineBusy):
            with engine.update_lock():
                pass
        return "ran"

    monkeypatch.setattr(main, "run_audit", run_audit)
    assert main.main(["-t", "example.com", "--output-dir", str(tmp_path)]) == "ran"
    with engine.update_lock(), pytest.raises(engine.EngineBusy):
        main.main(["-t", "example.com", "--output-dir", str(tmp_path)])
