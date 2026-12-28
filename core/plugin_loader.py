import json
import importlib.util
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
PLUGINS_DIR = BASE_DIR / "plugins"


def plugin_folders():
    if not PLUGINS_DIR.exists():
        return []
    return [f for f in PLUGINS_DIR.iterdir() if f.is_dir() and (f / "manifest.json").exists()]


def read_manifest(folder):
    with open(folder / "manifest.json", "r", encoding="utf-8") as f:
        return json.load(f)


def load_plugin(folder):
    manifest = read_manifest(folder)
    spec = importlib.util.spec_from_file_location(manifest["name"], folder / manifest["entry"])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, manifest["class"])()


def load_plugins():
    return [load_plugin(folder) for folder in plugin_folders()]
