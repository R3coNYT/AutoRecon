"""Long tasks of the desktop app other than a scan. Each one takes its request and a log function."""
import sys

from core.engine import ROOT, scan_lock
from core.plugin_loader import load_plugin, plugin_folders, read_manifest
from core.scan_prep import check_target, safe_name

MAPPING = ROOT / "plugins" / "mapping"
MAPS = MAPPING / "results"


class JobError(RuntimeError):
    """The message is for the user."""


def find_plugin(name: str):
    folder = next((f for f in plugin_folders() if f.name == name), None)
    if folder is None:
        raise JobError(f"This plugin no longer exists: {name}")
    return folder


def run_plugin(request: dict, log):
    folder = find_plugin(request["id"])
    form = read_manifest(folder).get("app") or {}
    values = {}
    for item in form.get("fields", []):
        value = str(request["values"].get(item["name"], "")).strip()
        if item.get("type") == "target":
            check_target(value)
        values[item["name"]] = value
    plugin = load_plugin(folder)
    if not hasattr(plugin, "run_app"):
        raise JobError("This plugin only runs in the CLI.")
    with scan_lock():
        plugin.run_app(values, log)


def run_map(request: dict, log):
    target = request["target"].strip()
    check_target(target)
    client = MAPS / safe_name(request["client"].strip())
    if (client / safe_name(target) / "topology.html").exists() and not request.get("replace"):
        raise JobError("This target already has a map. Confirm that it can be replaced.")
    if str(MAPPING) not in sys.path:
        sys.path.insert(0, str(MAPPING))
    import discovery
    import runner

    runner.draw_header = log  # the banner of the CLI
    gateway = None if sys.platform == "win32" else discovery.detect_default_gateway()
    with scan_lock():
        if runner.map_target(client, target, MAPPING, gateway) is None:
            raise JobError("No host answered, or Nmap could not run. The log says which.")


def install_tool(request: dict, log):
    from core import tools
    with scan_lock():
        tools.install(request["tool"], log)


JOBS = {"plugin": run_plugin, "map": run_map, "install": install_tool}
