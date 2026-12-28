"""Prepare the folder of a scan. Used by the CLI menu and the desktop app."""
import ipaddress
import re
import shutil
import zipfile
from datetime import datetime
from pathlib import Path


def safe_name(text: str) -> str:
    """Folder name for a client or a target. '.' and '..' would point outside the results."""
    name = re.sub(r"[^a-zA-Z0-9._-]", "_", text)
    if not name.strip("."):
        raise ValueError(f"Invalid name: {text!r}")
    return name


def prepare_output_dir(client_folder: Path, target: str) -> Path:
    """Create the folder of a target, archiving the previous scan as a ZIP in backup/."""
    safe_target = safe_name(target)
    output_dir = client_folder / safe_target

    if output_dir.exists():
        # Collect items to archive (everything except backup/)
        items_to_backup = [p for p in output_dir.iterdir() if p.name != "backup"]
        if items_to_backup:
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            prefix = "ai_" if (output_dir / "ai_scan").exists() else ""
            backup_dir = output_dir / "backup"
            backup_dir.mkdir(parents=True, exist_ok=True)
            zip_path = backup_dir / f"{prefix}{safe_target}_{ts}.zip"
            try:
                with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                    for item in items_to_backup:
                        if item.is_dir():
                            for file in item.rglob("*"):
                                zf.write(file, file.relative_to(output_dir))
                        else:
                            zf.write(item, item.relative_to(output_dir))
            except BaseException:
                zip_path.unlink(missing_ok=True)
                raise
            # Remove backed-up content (keep backup/ intact)
            for item in items_to_backup:
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()
    else:
        output_dir.mkdir(parents=True)

    try:
        (output_dir / "target.txt").write_text(target, encoding="utf-8")
    except Exception:
        pass
    return output_dir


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
