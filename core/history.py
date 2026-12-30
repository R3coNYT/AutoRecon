"""
The scans of a target. The last one is in results/<client>/<target>/, and each older one is a ZIP of that folder in backup/.
review.json, with the decisions about the findings, stays next to them: it is about the target, not about one scan.
"""
import json
import re
import shutil
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

ARCHIVES = "backup"
DECISIONS = "review.json"
MAX_REPORT = 300 * 1024 * 1024
_STAMP = re.compile(r"_(\d{8}-\d{6})\.zip$")


def archive(folder: Path) -> Path | None:
    """Move the scan of this folder into a ZIP. Its files are only removed once the ZIP is complete."""
    items = [p for p in folder.iterdir() if p.name not in (ARCHIVES, DECISIONS)]
    if not items:
        return None
    prefix = "ai_" if (folder / "ai_scan").exists() else ""
    moment = datetime.now()
    while (file := folder / ARCHIVES / f"{prefix}{folder.name}_{moment:%Y%m%d-%H%M%S}.zip").exists():
        moment += timedelta(seconds=1)  # never over another scan
    file.parent.mkdir(exist_ok=True)
    temporary = file.with_name(file.name + ".tmp")
    try:
        with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as made:
            for item in items:
                for path in sorted(item.rglob("*")) if item.is_dir() else [item]:
                    made.write(path, path.relative_to(folder))
        with zipfile.ZipFile(temporary) as made:
            if made.testzip():
                raise OSError("The previous scan could not be archived correctly.")
        temporary.replace(file)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    for item in items:
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink()
    return file


def archive_of(folder: Path, version: str) -> Path:
    """The ZIP of a previous scan. The name comes from outside: it can only be one of this folder."""
    file = folder / ARCHIVES / version
    if Path(version).name != version or file.suffix != ".zip" or not file.is_file():
        raise ValueError("This scan no longer exists.")
    return file


def read(folder: Path, version: str = None) -> dict:
    """The report of the last scan, or of a previous one. ValueError when there is none or it cannot be read."""
    try:
        if version:
            with zipfile.ZipFile(archive_of(folder, version)) as file:
                if file.getinfo("report.json").file_size > MAX_REPORT:
                    raise ValueError("This report is too large.")
                text = file.read("report.json")
        else:
            text = (folder / "report.json").read_bytes()
        report = json.loads(text)
    except (KeyError, FileNotFoundError):
        raise ValueError("This scan has no report.") from None
    except (zipfile.BadZipFile, OSError, json.JSONDecodeError, UnicodeDecodeError, NotImplementedError, RuntimeError):
        raise ValueError("This report is damaged and cannot be read.") from None
    if not isinstance(report, dict) or not isinstance(report.get("subdomains"), dict):
        raise ValueError("This report is damaged and cannot be read.")
    return report


def previous(folder: Path) -> list[dict]:
    """The scans in backup/, latest first: id, date, ai, partial, hosts, error."""
    found = []
    for file in (folder / ARCHIVES).glob("*.zip"):
        try:
            moment = datetime.strptime(_STAMP.search(file.name).group(1), "%Y%m%d-%H%M%S")
        except (AttributeError, ValueError):
            moment = datetime.fromtimestamp(file.stat().st_mtime)
        scan = {"id": file.name, "date": moment.isoformat(timespec="seconds"), "ai": file.name.startswith("ai_"),
                "partial": False, "hosts": 0, "error": None}
        try:
            report = read(folder, file.name)
            scan.update(date=str(report.get("generated_at") or scan["date"]), partial=report.get("partial") is True,
                        hosts=len(report["subdomains"]))
        except ValueError as e:
            scan["error"] = str(e)
        found.append(scan)
    return sorted(found, key=lambda scan: scan["date"], reverse=True)
