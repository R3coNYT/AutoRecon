"""Settings kept in .env and personalize_pdf/. Shared by the CLI menu and the desktop app."""
import base64
import io
import os
import re
import shutil
from pathlib import Path

from core import ai_providers
from core.engine import ROOT
from core.nmap_scan import NMAP_MODES, split_custom_args

ENV_FILE = ROOT / ".env"
PDF_DIR = ROOT / "personalize_pdf"
IMAGES = ("logo", "sign")
PROVIDERS = tuple(ai_providers.PROVIDERS.values())
_KEY = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
_TRUE = ("true", "1", "yes")


# ── .env ──────────────────────────────────────────────────────────────────────

def ensure_env_file(env_file: Path) -> bool:
    """Create .env from the example when it is missing. Returns True if it was created."""
    if env_file.exists():
        return False
    example = env_file.with_name(".env.example")
    if example.exists():
        shutil.copy(example, env_file)
    else:
        env_file.touch()
    return True


def _parse(text: str) -> dict:
    from dotenv import dotenv_values
    return {key.upper(): value or "" for key, value in dotenv_values(stream=io.StringIO(text), interpolate=True).items()}


def _format(key: str, value: str) -> str:
    """KEY=value, quoted only when the value would not be read back as it is."""
    if "\n" in value or "\r" in value or "\0" in value:
        raise ValueError("A setting must be on one line.")
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    for line in (f"{key}={value}", f"{key}='{escaped}'"):
        if _parse(line).get(key) == value:
            return line
    raise ValueError(f"This value cannot be saved in .env: {key}")


def set_env_values(env_file: Path, values: dict):
    """Update KEY=value lines in .env (case-insensitive key match), appending missing keys."""
    lines = env_file.read_text(encoding="utf-8-sig").splitlines()
    formatted = {key: _format(key, value) for key, value in values.items()}
    found = set()
    for i, line in enumerate(lines):
        match = _KEY.match(line)
        # Every occurrence, because the last one wins when the file is read
        if match and match.group(1).upper() in formatted:
            key = match.group(1).upper()
            lines[i] = formatted[key]
            found.add(key)
    missing = [line for key, line in formatted.items() if key not in found]
    if missing:
        if lines and lines[-1].strip():
            lines.append("")
        lines += missing
    # Replaced in one go: a crash must not leave half of the keys
    env_file = env_file.resolve()
    temporary = env_file.with_name(env_file.name + ".tmp")
    temporary.touch(mode=0o600)
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(temporary, env_file)


def report_language() -> str:
    env = _parse(ENV_FILE.read_text(encoding="utf-8-sig")) if ENV_FILE.exists() else {}
    return env.get("AI_REPORT_LANGUAGE", "").strip().lower() or "english"


# ── Settings of the app ───────────────────────────────────────────────────────

def read_settings() -> dict:
    """API keys are only reported as present, never returned."""
    env = _parse(ENV_FILE.read_text(encoding="utf-8-sig")) if ENV_FILE.exists() else {}
    on = {name: env.get(name, "").strip().lower() in _TRUE
          for name in ("CUSTOM_NMAP_SCAN", "FULL_NMAP_SCAN", "TOP_200_NMAP_SCAN", "ENABLE_AI")}
    mode = ("custom" if on["CUSTOM_NMAP_SCAN"] else "full" if on["FULL_NMAP_SCAN"]
            else "top200" if on["TOP_200_NMAP_SCAN"] else "auto")
    name_file = PDF_DIR / "name.txt"
    return {
        "nmapMode": mode,
        "nmapArgs": env.get("CUSTOM_NMAP_ARGS", "").strip(),
        "shodanKey": bool(env.get("SHODAN_API_KEY", "").strip()),
        "ai": on["ENABLE_AI"],
        "aiProvider": ai_providers.active(env).id,
        **{f"{provider.id}Key": bool(ai_providers.key_of(provider, env)) for provider in PROVIDERS},
        **{f"{provider.id}Model": ai_providers.model_of(provider, env) for provider in PROVIDERS},
        "language": report_language(),
        "name": name_file.read_text(encoding="utf-8-sig").strip() if name_file.exists() else "",
        "images": {kind: _preview(kind) for kind in IMAGES},
    }


def list_models(provider_id: str) -> list:
    """The models of an AI: those that the saved key can use, or the usual ones without a key."""
    provider = ai_providers.PROVIDERS[provider_id]
    env = _parse(ENV_FILE.read_text(encoding="utf-8-sig")) if ENV_FILE.exists() else {}
    key = ai_providers.key_of(provider, env)
    return ai_providers.list_models(provider, key) if key else ai_providers.known_models(provider)


def _preview(kind: str) -> str | bool:
    """A small copy of the image as a data URL. False without an image, True when it cannot be shown."""
    source = next((path for path in sorted(PDF_DIR.glob(f"{kind}.*")) if path.suffix != ".tmp"), None)
    if source is None:
        return False
    try:
        from PIL import Image
        with Image.open(source) as image:
            image.thumbnail((480, 240))
            small = io.BytesIO()
            image.convert("RGBA").save(small, "PNG")
    except Exception:
        return True
    return "data:image/png;base64," + base64.b64encode(small.getvalue()).decode()


def save_settings(changes: dict) -> dict:
    """Save the given settings only. An empty API key removes it."""
    values = {}
    if "nmapMode" in changes:
        mode = changes["nmapMode"]
        if mode not in NMAP_MODES:
            raise ValueError(f"Unknown Nmap mode: {mode}")
        values.update(nmap_env(mode))
    if "nmapArgs" in changes:
        try:
            split_custom_args(changes["nmapArgs"])
        except ValueError as e:
            raise ValueError(f"Invalid Nmap arguments: {e}") from None
        values["CUSTOM_NMAP_ARGS"] = changes["nmapArgs"].strip()
    if "ai" in changes:
        values["ENABLE_AI"] = "true" if changes["ai"] else "false"
    if "aiProvider" in changes:
        if changes["aiProvider"] not in ai_providers.PROVIDERS:
            raise ValueError(f"Unknown AI: {changes['aiProvider']}")
        values["AI_PROVIDER"] = changes["aiProvider"]
    for field, key in (("shodanKey", "SHODAN_API_KEY"), *((f"{p.id}Key", p.key_env) for p in PROVIDERS)):
        if field in changes:
            secret = changes[field].strip()
            if not secret.isascii() or any(c.isspace() for c in secret):
                raise ValueError("An API key has no space or special character.")
            values[key] = secret
    for provider in PROVIDERS:
        if f"{provider.id}Model" in changes:
            values[provider.model_env] = changes[f"{provider.id}Model"].strip() or provider.default_model
    if "language" in changes:
        values["AI_REPORT_LANGUAGE"] = changes["language"].strip().lower() or "english"
    if values:
        ensure_env_file(ENV_FILE)
        set_env_values(ENV_FILE, values)
    if "name" in changes:
        PDF_DIR.mkdir(exist_ok=True)
        (PDF_DIR / "name.txt").write_text(" ".join(changes["name"].split()), encoding="utf-8")
    return read_settings()


def nmap_env(mode: str) -> dict:
    """Values of .env that select an Nmap mode."""
    return {
        "FULL_NMAP_SCAN": "true" if mode == "full" else "false",
        "TOP_200_NMAP_SCAN": "true" if mode == "top200" else "false",
        "CUSTOM_NMAP_SCAN": "true" if mode == "custom" else "false",
    }


def set_image(kind: str, source: str) -> dict:
    """Use an image as the logo or the signature of the PDF reports."""
    from PIL import Image

    if kind not in IMAGES:
        raise ValueError(f"Unknown image: {kind}")
    PDF_DIR.mkdir(exist_ok=True)
    temporary = PDF_DIR / f"{kind}.png.tmp"
    try:
        with Image.open(source, formats=("PNG", "JPEG")) as image:
            image.thumbnail((2000, 2000))
            image.convert("RGBA").save(temporary, "PNG")
    except Exception:
        temporary.unlink(missing_ok=True)
        raise ValueError("This file is not a readable PNG or JPEG image.") from None
    os.replace(temporary, PDF_DIR / f"{kind}.png")
    return read_settings()
