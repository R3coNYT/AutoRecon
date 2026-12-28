"""
Installs, repairs and updates the engine, for the CLI scripts and for the desktop app.

    python -m core.install apply --to <engine> --program app   code and packages, from this copy
    python -m core.install env --program cli [--upgrade]       packages of this engine
    python -m core.install idle                                fails while a scan is running
    python -m core.install leave --program cli                 the CLI no longer uses this engine

Runs before the engine has its packages: standard library only.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from core.engine import ROOT, EngineBusy, update_lock
from core.tools import InstallError, run_logged

OLDEST_PYTHON = (3, 10)
OFFICIAL_PLUGINS = ("mapping", "ping")
ENV = "autorecon_env"


# ── What is installed ─────────────────────────────────────────────────────────

def version(root: Path) -> tuple:
    """(0, 0, 0) for an engine older than core/VERSION."""
    try:
        major, minor, patch = (root / "core" / "VERSION").read_text(encoding="utf-8").strip().split(".")
        return int(major), int(minor), int(patch)
    except (OSError, ValueError):
        return 0, 0, 0


def is_installed(root: Path) -> bool:
    return (root / "core" / "orchestrator.py").is_file()


def programs(root: Path) -> list:
    """Which of "cli" and "app" use the engine."""
    try:
        listed = json.loads((root / "engine.json").read_text(encoding="utf-8"))["programs"]
        return [name for name in ("cli", "app") if name in listed]
    except FileNotFoundError:
        return ["cli"] if is_installed(root) else []  # only the CLI came without this file
    except (OSError, ValueError, KeyError, TypeError):
        return ["cli"]


def register(root: Path, program: str, already=None):
    _write_programs(root, set(programs(root) if already is None else already) | {program})


def leave(root: Path, program: str):
    _write_programs(root, set(programs(root)) - {program})


def _write_programs(root: Path, names: set):
    temporary = root / "engine.json.tmp"
    temporary.write_text(json.dumps({"programs": sorted(names, reverse=True)}) + "\n", encoding="utf-8")
    os.replace(temporary, root / "engine.json")


# ── Python packages ───────────────────────────────────────────────────────────

def env_python(root: Path) -> Path:
    return root / ENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python3")


def fingerprint(requirements: Path) -> str:
    """The same whatever the line endings. The app computes it too (see engine.rs)."""
    return hashlib.sha256(requirements.read_bytes().replace(b"\r", b"")).hexdigest()


def _works(python: Path) -> bool:
    """A virtual environment breaks when the Python it comes from is removed."""
    code = f"import sys, pip; sys.exit(sys.version_info < {OLDEST_PYTHON})"
    try:
        return python.is_file() and subprocess.run(
            [str(python), "-c", code], capture_output=True, stdin=subprocess.DEVNULL, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def prepare_env(root: Path, requirements: Path, log, upgrade=False):
    """Create or complete the virtual environment. Does nothing when it is already right."""
    folder, python, marker = root / ENV, env_python(root), root / ENV / ".requirements"
    aside = root / (ENV + ".old")
    wanted = fingerprint(requirements)
    works = _works(python)
    before = marker.read_text(encoding="utf-8").strip() if marker.is_file() else None
    if works and before == wanted and not upgrade:
        log("Python packages are already installed")
        return
    if not works:
        if sys.version_info < OLDEST_PYTHON:
            raise InstallError("Python 3.10 or newer is needed.")
        shutil.rmtree(aside, ignore_errors=True)
        if folder.exists():
            folder.rename(aside)
    try:
        if not works:
            log("Creating the Python environment")
            run_logged([sys.executable, "-m", "venv", str(folder)], log)
        # Left as it is by a power cut: the environment is then known to be incomplete
        marker.write_text("installing", encoding="utf-8")
        pip = [str(python), "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
               "--progress-bar", "off"]
        if not works:
            run_logged([*pip, "--upgrade", "pip"], log, check=False)
        packages = [*(["--upgrade"] if upgrade else []), "-r", str(requirements)]
        try:
            run_logged([*pip, *packages], log)
        except InstallError as e:
            if "OSError" not in str(e):
                raise
            log("Trying again without the files that pip kept from earlier")  # one of them may be unreadable
            run_logged([*pip, "--no-cache-dir", *packages], log)
        marker.write_text(wanted, encoding="utf-8")
    except BaseException:
        if not works:
            shutil.rmtree(folder, ignore_errors=True)
            if aside.exists() and not folder.exists():
                aside.rename(folder)
        elif before is None:
            marker.unlink(missing_ok=True)
        else:
            marker.write_text(before, encoding="utf-8")  # pip keeps the former packages when it fails
        raise
    shutil.rmtree(aside, ignore_errors=True)


# ── Code ──────────────────────────────────────────────────────────────────────

def _files(folder: Path) -> list:
    return [path.relative_to(folder) for path in folder.rglob("*")
            if path.is_file() and "__pycache__" not in path.parts]


def _belongs_to_user(file: Path, root: Path) -> bool:
    """Present files that an update must not replace."""
    if file.parts[0] == "personalize_pdf":
        return (root / "personalize_pdf").exists()
    return (file.parts[0] == "plugins" and len(file.parts) > 2 and file.parts[1] not in OFFICIAL_PLUGINS
            and (root / "plugins" / file.parts[1]).exists())


def replace_code(source: Path, root: Path):
    """Swap the code. A failure or a power cut brings the former code back, see recover()."""
    work = root / ".update"
    recover(root)
    new = [file for file in _files(source) if not _belongs_to_user(file, root)]
    gone = [Path("core") / file for file in _files(root / "core") if not (source / "core" / file).exists()]
    for file in new:
        (work / "new" / file).parent.mkdir(parents=True, exist_ok=True)
        # The date must be today's: Python compares it to refresh its cache
        shutil.copyfile(source / file, work / "new" / file)
        shutil.copymode(source / file, work / "new" / file)
    journal = work / "journal.json"
    draft = work / "journal.tmp"
    draft.write_text(json.dumps([file.as_posix() for file in new if not (root / file).exists()]), encoding="utf-8")
    os.replace(draft, journal)
    try:
        for file in [*new, *gone]:
            if (root / file).exists():
                (work / "old" / file).parent.mkdir(parents=True, exist_ok=True)
                os.replace(root / file, work / "old" / file)
            if (work / "new" / file).exists():
                (root / file).parent.mkdir(parents=True, exist_ok=True)
                os.replace(work / "new" / file, root / file)
    except BaseException:
        recover(root)
        raise
    journal.unlink()  # from here on, the new code stays
    shutil.rmtree(work, ignore_errors=True)


def recover(root: Path):
    """Undo an update that did not reach its end."""
    work = root / ".update"
    journal = work / "journal.json"
    if journal.is_file():
        for file in json.loads(journal.read_text(encoding="utf-8")):
            (root / file).unlink(missing_ok=True)
        old = work / "old"
        for file in _files(old) if old.exists() else []:
            (root / file).parent.mkdir(parents=True, exist_ok=True)
            os.replace(old / file, root / file)
        journal.unlink()
    shutil.rmtree(work, ignore_errors=True)


def apply(source: Path, root: Path, program: str, step, log):
    """Install the engine of source in root, or only what is missing there."""
    root.mkdir(parents=True, exist_ok=True)
    with update_lock(root / ".locks"):
        recover(root)
        users = programs(root)
        replace = not is_installed(root) or version(root) < version(source)
        step("packages")
        # First, so that a failure leaves an engine that still runs
        prepare_env(root, (source if replace else root) / "requirements.txt", log)
        step("files")
        if replace:
            replace_code(source, root)
        register(root, program, users)


# ── Command ───────────────────────────────────────────────────────────────────

def main(arguments=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m core.install")
    parser.add_argument("action", choices=("apply", "env", "idle", "leave"))
    parser.add_argument("--to", type=Path)
    parser.add_argument("--program", choices=("cli", "app"), default="cli")
    parser.add_argument("--upgrade", action="store_true")
    parser.add_argument("--json", action="store_true", help="one JSON event per line, for the app")
    options = parser.parse_args(arguments)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    def send(kind, text):
        print(json.dumps({"type": kind, "text": text}) if options.json else text, flush=True)

    try:
        if options.action == "apply":
            if not options.to:
                parser.error("apply needs --to")
            apply(ROOT, options.to.resolve(), options.program, lambda name: send("step", name),
                  lambda text: send("log", text))
            return 0
        with update_lock():
            if options.action == "env":
                prepare_env(ROOT, ROOT / "requirements.txt", lambda text: send("log", text), options.upgrade)
                register(ROOT, options.program)
            if options.action == "leave":
                leave(ROOT, options.program)
        return 0
    except (InstallError, EngineBusy, ValueError) as e:
        send("error", str(e))
    except PermissionError as e:
        send("error", f"{e.filename or 'A file'} cannot be changed: it is protected, or in use by a program.")
    except OSError as e:
        send("error", f"The engine could not be changed: {e}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
