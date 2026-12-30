"""Prepare the folder of a scan. Used by the CLI menu and the desktop app."""
import ipaddress
import re
from pathlib import Path

from core import history


def safe_name(text: str) -> str:
    """Folder name for a client or a target. '.' and '..' would point outside the results."""
    name = re.sub(r"[^a-zA-Z0-9._-]", "_", text)
    if not name.strip("."):
        raise ValueError(f"Invalid name: {text!r}")
    return name


def prepare_output_dir(client_folder: Path, target: str) -> Path:
    """Create the folder of a target, archiving the previous scan as a ZIP in backup/."""
    output_dir = client_folder / safe_name(target)
    output_dir.mkdir(parents=True, exist_ok=True)
    history.archive(output_dir)
    try:
        (output_dir / "target.txt").write_text(target, encoding="utf-8")
    except OSError:
        pass
    return output_dir


def keep_previous(output_dir: Path, target: str, results: Path):
    """The same for a folder given to main.py, only when it is results/<client>/<target>: elsewhere, files may not be ours."""
    output_dir = output_dir.resolve()
    if output_dir.parent.parent == results.resolve() and (output_dir / "report.json").exists():
        history.archive(output_dir)
        (output_dir / "target.txt").write_text(target, encoding="utf-8")


def interrupted(output_dir: Path, target: str) -> dict:
    """
    The report of a scan that was stopped before its end, with "resume": the hosts it had to scan and its options.
    ValueError when there is nothing to finish.
    """
    report = history.read(output_dir)
    left = report.get("resume")
    if report.get("partial") is not True or not isinstance(left, dict) or not left.get("hosts") or not isinstance(left.get("options"), dict):
        raise ValueError("There is no interrupted scan to finish in this folder.")
    if report.get("input_target") != target:
        raise ValueError(f"The interrupted scan of this folder is about {report.get('input_target')}, not {target}.")
    return report


_HOSTNAME = re.compile(r"(?=.{1,253}\Z)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*\Z", re.I)


def check_target(target: str):
    try:
        if "/" in target:
            ipaddress.ip_network(target, strict=False)
        elif ":" in target:
            ipaddress.ip_address(target)
        elif not _HOSTNAME.match(target):
            raise ValueError
    except ValueError:
        raise ValueError(f"This target is not a valid IP address, domain or range: {target}") from None
