"""
Answers one short request of the desktop app: python -m core.app_api, from the engine folder.
JSON request on stdin, then {"ok": ...} or {"error": "message for the user"} on stdout.
"""
import json
import os
import re
import sys
from datetime import datetime

from core import app_jobs
from core.engine import ROOT


def list_plugins(_request) -> list:
    from core.plugin_loader import plugin_folders, read_manifest

    plugins = []
    for folder in sorted(plugin_folders(), key=lambda f: f.name.lower()):
        plugin = {"id": folder.name, "name": folder.name, "description": "", "form": None, "screen": None,
                  "error": None}
        try:
            manifest = read_manifest(folder)
            plugin["name"] = str(manifest["name"])
            plugin["description"] = str(manifest.get("description", ""))
            app = manifest.get("app") or {}
            if app.get("screen") == "mapping" and folder == app_jobs.MAPPING:
                plugin["screen"] = "mapping"
            elif app:
                plugin["form"] = {"action": str(app.get("action", "Run")), "fields": [
                    {"name": str(f["name"]), "label": str(f.get("label", f["name"])),
                     "type": "target" if f.get("type") == "target" else "text",
                     "placeholder": str(f.get("placeholder", ""))} for f in app["fields"]]}
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            plugin["error"] = f"Its manifest.json cannot be used: {type(e).__name__} {e}"
        plugins.append(plugin)
    return plugins


def _folders(path) -> list:
    return sorted((p for p in path.iterdir() if p.is_dir()), key=lambda p: p.name.lower()) if path.exists() else []


def _attached_since(report, moment: float) -> bool:
    """pdf_merge.py leaves a dated copy of the report each time it adds a map."""
    dates = [re.search(r"\.backup_(\d{8}-\d{6})$", p.stem) for p in report.parent.glob("report.backup_*.pdf")]
    return any(datetime.strptime(d.group(1), "%Y%m%d-%H%M%S").timestamp() >= int(moment) for d in dates if d)


def list_maps(_request=None) -> list:
    maps = []
    for client in _folders(app_jobs.MAPS):
        reports = [p.parent.name for p in (ROOT / "results" / client.name).glob("*/report.pdf")]
        for folder in _folders(client):
            page = folder / "topology.html"
            if not page.exists():
                continue  # stopped or failed
            try:
                hosts = len(json.loads((folder / "inventory.json").read_text(encoding="utf-8")))
            except (OSError, ValueError):
                hosts = None
            target = folder / "target.txt"
            made = page.stat().st_mtime
            maps.append({
                "id": f"{client.name}/{folder.name}", "client": client.name,
                "target": target.read_text(encoding="utf-8").strip() if target.exists() else folder.name,
                "hosts": hosts, "generatedAt": int(made * 1000),
                # The report of the same target first
                "reports": sorted(reports, key=lambda name: (name != folder.name, name.lower())),
                "attached": [name for name in reports
                             if _attached_since(ROOT / "results" / client.name / name / "report.pdf", made)],
            })
    return sorted(maps, key=lambda m: -m["generatedAt"])


def attach_map(request) -> list:
    known = next((m for m in list_maps() if m["id"] == request["map"]), None)
    if known is None or request["report"] not in known["reports"]:
        raise ValueError("This map or this report no longer exists.")
    if str(app_jobs.MAPPING) not in sys.path:
        sys.path.insert(0, str(app_jobs.MAPPING))
    from pdf_merge import merge_mapping_into_recon_pdf
    try:
        merge_mapping_into_recon_pdf(ROOT / "results" / known["client"] / request["report"] / "report.pdf",
                                     app_jobs.MAPS / request["map"] / "executive_report.pdf")
    except PermissionError:
        raise ValueError("The report is open in another program. Close it, then try again.") from None
    return list_maps()


def _scan_folder(request):
    """results/<client>/<target>, or results/<scan> for a scan made without the menu."""
    results = (ROOT / "results").resolve()
    parts = str(request["id"]).split("/")
    folder = results.joinpath(*parts).resolve()
    if len(parts) > 2 or folder == results or not folder.is_relative_to(results) or not folder.is_dir():
        raise ValueError("This scan no longer exists.")
    return folder


def findings(request) -> dict:
    from core import review
    return review.examine(_scan_folder(request), request.get("version"), request.get("against"))


def decide(request) -> dict:
    from core import review
    review.decide(_scan_folder(request), request["key"], request["state"], request.get("note", ""), request.get("version"))
    return findings(request)


def count_findings(_request) -> dict:
    """Findings that need attention in the last scan of each target: {id: {severity: count}}. Unreadable reports are left out."""
    from collections import Counter

    from core import history, review
    counts, results = {}, ROOT / "results"
    for pattern in ("*/report.json", "*/*/report.json"):
        for file in results.glob(pattern):
            folder = file.parent
            try:
                try:
                    saved = review.decisions(folder)
                except ValueError:
                    saved = {}  # the report itself says that they cannot be read
                counts[folder.relative_to(results).as_posix()] = Counter(
                    f["severity"] for f in review.reviewed(history.read(folder), saved) if review.to_handle(f))
            except (ValueError, KeyError, AttributeError, TypeError):
                continue
    return counts


def report_pdf(request):
    """Bring report.pdf up to date with the decisions, or make it."""
    from core import review
    review.refresh_pdf(_scan_folder(request))


def _settings(name):
    def call(request):
        from core import settings
        if name == "save":
            return settings.save_settings(request["changes"])
        if name == "image":
            return settings.set_image(request["kind"], request["path"])
        if name == "models":
            return settings.list_models(request["provider"])
        return settings.read_settings()
    return call


def list_tools(_request) -> list:
    from core.app_bridge import add_python_tools
    from core.tools import check_all
    add_python_tools()
    return check_all()


def _scope(name):
    def call(request):
        from core import scope
        if name == "parse":
            return scope.parse(request["text"])
        if name == "save":
            scope.save(request["client"], request["target"], request["scope"])
        return scope.every()
    return call


ACTIONS = {
    "scopes": _scope("list"), "saveScope": _scope("save"), "parseScope": _scope("parse"),
    "settings": _settings("read"), "saveSettings": _settings("save"), "setImage": _settings("image"),
    "models": _settings("models"),
    "findings": findings, "decide": decide, "countFindings": count_findings, "reportPdf": report_pdf,
    "tools": list_tools, "plugins": list_plugins, "maps": list_maps, "attachMap": attach_map,
}


def main():
    os.chdir(ROOT)
    # stdout is for the answer only: whatever a module prints goes to stderr
    out = os.dup(1)
    os.dup2(2, 1)
    try:
        request = json.loads(sys.stdin.buffer.readline())
        answer = {"ok": ACTIONS[request["action"]](request)}
    except Exception as e:
        if not isinstance(e, ValueError):
            import traceback
            traceback.print_exc()
        answer = {"error": str(e) or type(e).__name__}
    with open(out, "wb") as stream:
        stream.write(json.dumps(answer).encode("ascii") + b"\n")


if __name__ == "__main__":
    main()
