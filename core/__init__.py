"""Imported before every module of the engine: makes the tools it installs reachable."""
import os
from pathlib import Path

BIN_DIR = Path(__file__).resolve().parent.parent / "bin"


def _add_to_path():
    path = os.environ.get("PATH", "")
    known = path.split(os.pathsep)
    if str(BIN_DIR) not in known:
        path = str(BIN_DIR) + os.pathsep + path  # installed on purpose for AutoRecon
    if os.name == "nt" and r"C:\Tools\bin" not in known:
        path += os.pathsep + r"C:\Tools\bin"  # where install.ps1 puts tools
    os.environ["PATH"] = path


_add_to_path()
