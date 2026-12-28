"""The CLI scripts with an engine that the desktop app installed, or that is already there. GitHub is a local folder."""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from test_install import USER_FILES, make_engine, read, write

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = os.name == "nt"
# On Windows, "bash" alone may be the one of WSL
BASH = os.environ.get("AUTORECON_TEST_BASH") or (None if WINDOWS else shutil.which("bash"))
SHELLS = [
    pytest.param("powershell", marks=pytest.mark.skipif(not WINDOWS, reason="Windows only")),
    pytest.param("bash", marks=pytest.mark.skipif(not BASH, reason="no bash")),
]
pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="git is not installed")


def git(folder, *arguments):
    return subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "-C", str(folder),
                           *arguments], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def github(tmp_path):
    """The main branch, with version 1.2.0."""
    folder = make_engine(tmp_path / "github", "1.2.0", {"AutoRecon.py": "1.2.0", "core/added.py": "new"})
    git(folder, "init", "-q")
    git(folder, "add", ".")
    git(folder, "commit", "-q", "-m", "1.2.0")
    git(folder, "branch", "-M", "main")
    return folder


def functions(script: str) -> str:
    """A PowerShell script without what it does, only its functions."""
    text = (ROOT / script).read_text(encoding="utf-8-sig")
    return "\n".join(re.findall(r"^function .*?^\}", text, flags=re.M | re.S))


def install(shell, github, root):
    if shell == "powershell":
        script = (f"$ErrorActionPreference = 'Stop'\n$RepoUrl = '{github}'\n$InstallDir = '{root}'\n"
                  f"{functions('install.ps1')}\nInstall-Engine\n")
    else:
        script = (ROOT / "AutoRecon.sh").read_text(encoding="utf-8").replace('main "$@"', "")
        script += (f"\nREPO_URL='{github.as_posix()}' INSTALL_DIR='{root.as_posix()}' PLATFORM=linux SUDO= USER=me\n"
                   "chown() { :; }\nclone_or_update_repo\n")
    return run(shell, script, root.parent)


def update(shell, github, root):
    address = "https://github.com/R3coNYT/AutoRecon.git"
    if shell == "powershell":
        script = (f"$ErrorActionPreference = 'Stop'\n$OFFICIAL_PLUGINS = @('mapping', 'ping')\n"
                  f"{functions('update.ps1')}\nConnect-Repository '{root}'\nSave-UserData '{root}'\n"
                  f"$null = Update-Code '{root}'\nRestore-UserData '{root}'\n")
        script = script.replace(address, str(github))
    else:
        script = (ROOT / "update.sh").read_text(encoding="utf-8").split("# ── Main ──")[0]
        script = script.replace(address, github.as_posix())
        script += (f"\nINSTALL_DIR='{root.as_posix()}'\nconnect_repository\nsave_user_data\n"
                   "if update_code; then :; fi\nrestore_user_data\n")
    return run(shell, script, root.parent)


def run(shell, script, folder):
    file = folder / ("script.ps1" if shell == "powershell" else "script.sh")
    file.write_text(script, encoding="utf-8-sig" if shell == "powershell" else "utf-8", newline="\n")
    command = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"] if shell == "powershell" else [BASH]
    result = subprocess.run([*command, file.as_posix()], capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def times(root):
    return {path: path.stat().st_mtime_ns for path in root.rglob("*.py")}


@pytest.mark.parametrize("shell", SHELLS)
def test_first_installation(shell, github, tmp_path):
    root = tmp_path / "engine"
    root.mkdir()
    install(shell, github, root)
    assert (root / "main.py").read_text() == "1.2.0"
    assert git(root, "status", "--porcelain") == ""


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("version", ["1.2.0", "1.10.0"])
def test_the_cli_keeps_the_engine_of_the_app(shell, github, tmp_path, version):
    root = make_engine(tmp_path / "engine", version, {"AutoRecon.py": version, **USER_FILES})
    before = times(root)
    assert "already installed" in install(shell, github, root)
    assert times(root) == before
    assert read(root, USER_FILES) == USER_FILES


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("action", [install, update])
def test_an_older_engine_of_the_app_is_updated(shell, action, github, tmp_path):
    root = make_engine(tmp_path / "engine", "1.0.0", {"AutoRecon.py": "1.0.0", **USER_FILES})
    action(shell, github, root)
    assert (root / "main.py").read_text() == (root / "plugins/ping/plugin.py").read_text() == "1.2.0"
    assert (root / "core/added.py").exists()
    assert read(root, USER_FILES) == USER_FILES
    assert git(root, "rev-parse", "HEAD") == git(github, "rev-parse", "main")


@pytest.mark.parametrize("shell", SHELLS)
def test_a_clone_changed_by_the_app_can_still_be_updated(shell, github, tmp_path):
    root = tmp_path / "engine"
    install(shell, github, root)
    write(root, {"main.py": "1.1.0", "core/VERSION": "1.1.0"})  # git pull would refuse to replace it
    write(github, {"main.py": "1.3.0", "core/VERSION": "1.3.0"})
    git(github, "commit", "-q", "-a", "-m", "1.3.0")
    install(shell, github, root)
    assert (root / "main.py").read_text() == "1.3.0"


@pytest.mark.parametrize("shell", SHELLS)
def test_an_update_never_goes_back(shell, github, tmp_path):
    root = make_engine(tmp_path / "engine", "1.10.0", {"AutoRecon.py": "1.10.0"})
    assert "already up to date" in update(shell, github, root)
    assert (root / "main.py").read_text() == "1.10.0"
