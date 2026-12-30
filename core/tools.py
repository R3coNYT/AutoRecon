"""External tools of the engine: which ones are present, and how the app installs the others."""
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from core import BIN_DIR
from core.engine import ROOT

WINDOWS = os.name == "nt"
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_NUMBER = r"v?(\d+(?:\.\d+)+)"


# ── Ways to install ───────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Download:
    """An executable, alone or in an archive. Its version and its content are fixed."""
    url: str
    sha256: str
    size: int  # MB, shown before installing
    executable: str = ""  # its name in the archive, when it is not the one of the command
    kind = "download"


@dataclass(frozen=True)
class Installer(Download):
    """A Windows installer, which asks for administrator rights itself."""
    kind = "installer"


@dataclass(frozen=True)
class Pip:
    """Fixed versions and checksums. What they depend on is already in requirements.txt."""
    requirements: tuple
    kind = "pip"


@dataclass(frozen=True)
class Apt:
    package: str
    capabilities: bool = False
    kind = "apt"


@dataclass(frozen=True)
class Git:
    """A commit id is a hash of its content, so it is as good as a checksum."""
    url: str
    commit: str
    folder: str
    kind = "git"


@dataclass(frozen=True)
class Chromium:
    kind = "chromium"


@dataclass(frozen=True)
class Tool:
    name: str
    used_for: str
    commands: tuple = ()
    version: tuple = ()
    # The output must match: another program may have the same name
    pattern: str = _NUMBER
    strict: bool = False
    required: bool = False
    ai_only: bool = False
    windows: object = None
    linux: object = None
    manual: str = ""
    find: object = field(default=None, compare=False)


_GITHUB = "https://github.com/"
_PD = _GITHUB + "projectdiscovery/"
_SQLMAP = Pip((
    "sqlmap==1.10.12 --hash=sha256:ed4d729181cfcf7dd3ebc4d3a18d7845aef346e7eeca1159e54e04d0812f58e8",
))
_ARJUN = Pip((
    "arjun==2.2.7 --hash=sha256:b193cdaf97bf7b0e8cd91a41da778639e01fd9738d5f666a8161377f475ce72e",
    "dicttoxml==1.7.16 --hash=sha256:8677671496d0d38e66c7179f82a7e9059f94887777955dc71b0ac602ee637c26",
    "ratelimit==2.2.1 --hash=sha256:af8a9b64b821529aca09ebaf6d8d279100d766f19e90b5059ac6a718ca6dee42",
))


def find_httpx() -> str | None:
    """The Python package of the same name also installs a command called httpx."""
    scripts = Path(sys.executable).parent.resolve()
    folders = [f for f in os.environ.get("PATH", "").split(os.pathsep) if f and Path(f).resolve() != scripts]
    return shutil.which("httpx", path=os.pathsep.join(folders))


def _find_nmap():
    from core.nmap_scan import NMAP_BIN
    return shutil.which("nmap") or shutil.which(NMAP_BIN)


def _find_sqlmap():
    from core.sqli_scan import _find_sqlmap
    return _find_sqlmap()


def _find_sublist3r():
    script = ROOT / "Sublist3r" / "sublist3r.py"
    return str(script) if script.exists() else None


def _own_chromium():
    code = ("from playwright.sync_api import sync_playwright\n"
            "with sync_playwright() as p: print(p.chromium.executable_path)")
    path = _run([sys.executable, "-c", code]).strip().splitlines()
    return path[-1] if path and os.path.exists(path[-1]) else None


def installed_browser() -> tuple[str, str] | None:
    """(name that Playwright gives it, path) of Chrome or Edge, where Playwright looks for them."""
    if sys.platform == "win32":
        folders = [os.environ.get(name) for name in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
        ends = {"chrome": "Google/Chrome/Application/chrome.exe", "msedge": "Microsoft/Edge/Application/msedge.exe"}
        places = [(name, Path(folder) / end) for name, end in ends.items() for folder in folders if folder]
    else:
        places = [("chrome", Path("/opt/google/chrome/chrome")), ("msedge", Path("/opt/microsoft/msedge/msedge"))]
    return next(((name, str(path)) for name, path in places if path.is_file()), None)


def _find_chromium():
    """The Chromium of Playwright, or a browser of this computer that Playwright can drive."""
    try:
        import playwright  # noqa: F401
    except ImportError:
        return None
    return _own_chromium() or (installed_browser() or (None, None))[1]


CATALOGUE = [
    Tool("Nmap", "Ports and services", version=("--version",), pattern=r"Nmap version (\S+)", required=True,
         find=_find_nmap,
         windows=Installer("https://nmap.org/dist/nmap-7.95-setup.exe",
                           "c59b51d15b5965f27db4c5bbd21793ad6b492c8c751836ba8bd43829d791146e", 33),
         linux=Apt("nmap")),
    Tool("masscan", "Fast port discovery", ("masscan",), ("--version",), pattern=r"version (\S+)",
         windows=Download(_GITHUB + "bi-zone/masscan-ng/releases/download/v1.3.2/masscan-ng_win.zip",
                          "744f174dec481fe07c510ef3a14a41ba27455b42f74fc32ac18a23c41dfe5bbd", 3, "masscan-ng.exe"),
         linux=Apt("masscan", capabilities=True)),
    Tool("httpx", "Web service detection", version=("-version", "-duc"), pattern=r"Current Version: " + _NUMBER,
         strict=True, find=find_httpx,
         windows=Download(_PD + "httpx/releases/download/v1.9.0/httpx_1.9.0_windows_amd64.zip",
                          "636b65a77ed8469d0c2f27645cd7f9121f68d836c247b364a5e9995c45e49349", 19),
         linux=Download(_PD + "httpx/releases/download/v1.9.0/httpx_1.9.0_linux_amd64.zip",
                        "54c6c91d61d3b82ba79f93633df04bb547f0c954d9d9b0fb8bcedf158f85ff2f", 19)),
    Tool("nuclei", "Known vulnerabilities", ("nuclei",), ("-version", "-duc"),
         windows=Download(_PD + "nuclei/releases/download/v3.7.1/nuclei_3.7.1_windows_amd64.zip",
                          "080251f3a203ece0995686b55069cd309fecf947922fb3b1bc5f2b6cc59222a6", 39),
         linux=Download(_PD + "nuclei/releases/download/v3.7.1/nuclei_3.7.1_linux_amd64.zip",
                        "72dbc77e87b3a6751adc151e514b15f51e2c94e493a561fc9e1138397c6e22c6", 39)),
    Tool("sqlmap", "SQL injection", version=("--version",), find=_find_sqlmap,
         windows=_SQLMAP, linux=_SQLMAP),
    Tool("Sublist3r", "Subdomains", find=_find_sublist3r,
         windows=Git(_GITHUB + "aboul3la/Sublist3r.git", "729d649ec5370730172bf6f5314aafd68c874124", "Sublist3r"),
         linux=Git(_GITHUB + "aboul3la/Sublist3r.git", "729d649ec5370730172bf6f5314aafd68c874124", "Sublist3r")),
    Tool("subfinder", "Subdomains", ("subfinder",), ("-version", "-duc"),
         windows=Download(_PD + "subfinder/releases/download/v2.17.0/subfinder_2.17.0_windows_amd64.zip",
                          "a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103", 10),
         linux=Download(_PD + "subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip",
                        "a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37", 10)),
    Tool("gobuster", "Hidden directories", ("gobuster", "ffuf"), ("--version",),
         windows=Download(_GITHUB + "OJ/gobuster/releases/download/v3.8.2/gobuster_Windows_x86_64.zip",
                          "677abe8e56c5455804225ad2264dc6e9981e99673ef3ccd6a2fa2af8a2e92aba", 4),
         linux=Download(_GITHUB + "OJ/gobuster/releases/download/v3.8.2/gobuster_Linux_x86_64.tar.gz",
                        "c8a8c6a966eeb011d682a0ef2305a3e3a86b8b3fabe744350c00a766cc0f8021", 4)),
    Tool("arjun", "Hidden parameters", ("arjun",), windows=_ARJUN, linux=_ARJUN),
    Tool("gowitness", "Screenshots", ("gowitness",), ("version",),
         windows=Download(_GITHUB + "sensepost/gowitness/releases/download/3.2.2/gowitness-3.2.2-windows-amd64.exe",
                          "081edf246f12964b9e449698a1746642f61244710b24ca5d0df9edf1e1102d5b", 48),
         linux=Download(_GITHUB + "sensepost/gowitness/releases/download/3.2.2/gowitness-3.2.2-linux-amd64",
                        "063ac21063ec96992a9bd7216bf05b3e96afa01a05e1a908490a2b42f573a12a", 48)),
    Tool("Chromium", "DOM XSS", find=_find_chromium, windows=Chromium(), linux=Chromium()),
    Tool("theHarvester", "Emails and public hosts", ("theHarvester", "theharvester"),
         linux=Apt("theharvester"),
         manual="Follow the instructions of github.com/laramies/theHarvester, then check again."),
    Tool("amass", "AI scans", ("amass",), ("-version",), ai_only=True,
         windows=Download(_GITHUB + "owasp-amass/amass/releases/download/v5.1.3/amass_windows_amd64.tar.gz",
                          "1ddc3fd322ea52f0d3f4e59bf3535f8c53e68ccd79ab0566168a66d6c54bc602", 16),
         linux=Download(_GITHUB + "owasp-amass/amass/releases/download/v5.1.3/amass_linux_amd64.tar.gz",
                        "4c12b725e4ce4981ece93a5e1566bd7391be1f349468856a79d31a43012ae201", 16)),
    Tool("sslscan", "AI scans", ("sslscan",), ("--version",), ai_only=True, linux=Apt("sslscan"),
         windows=Download(_GITHUB + "rbsec/sslscan/releases/download/2.2.5/sslscan-2.2.5.zip",
                          "1de688cead085575461f33fe207b982ad5922c01e80efe75a9cb45bbaa9941bc", 3)),
]


# ── Detection ─────────────────────────────────────────────────────────────────

def _run(command: list, timeout=15) -> str:
    """Whatever a command prints. Empty when it cannot run."""
    if command[0].endswith(".py"):
        command = [sys.executable, *command]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=timeout)
        return _ANSI.sub("", result.stdout.decode("utf-8", "replace"))
    except (OSError, subprocess.SubprocessError):
        return ""


def _way(tool: Tool):
    """How this computer can install the tool, or None."""
    way = tool.windows if WINDOWS else tool.linux if sys.platform == "linux" else None
    if isinstance(way, Download) and platform.machine().lower() not in ("amd64", "x86_64"):
        return None
    if isinstance(way, Apt) and not (shutil.which("apt-get") and shutil.which("pkexec")):
        return None
    if isinstance(way, Git) and not shutil.which("git"):
        return None
    return way


def _source(way) -> str:
    if isinstance(way, Download):
        return f"{way.size} MB from {way.url.split('/')[2]}"
    return {"pip": "from pypi.org", "apt": "system package, asks for your password", "git": "from github.com",
            "chromium": "about 170 MB, from playwright.dev"}[way.kind]


def _manual(tool: Tool) -> str:
    native = tool.windows if WINDOWS else tool.linux
    if isinstance(native, Apt):
        return f"Install the {native.package} package of your system, then check again."
    if isinstance(native, Git):
        return "Install Git, then check again."
    return tool.manual or f"Install {tool.name} yourself, then check again."


def _locate(tool: Tool) -> str | None:
    return tool.find() if tool.find else next(filter(None, map(shutil.which, tool.commands)), None)


def check(tool: Tool) -> dict:
    path = _locate(tool)
    version = None
    if path and tool.version:
        match = re.search(tool.pattern, _run([path, *tool.version]))
        version = match.group(1) if match else None
        if tool.strict and not match:
            path = None
    way = None if path else _way(tool)
    return {
        "name": tool.name, "usedFor": tool.used_for, "required": tool.required, "aiOnly": tool.ai_only,
        "installed": bool(path), "version": version, "path": path,
        "source": _source(way) if way else None,
        "manual": None if path or way else _manual(tool),
    }


def check_all() -> list:
    with ThreadPoolExecutor(6) as pool:
        return list(pool.map(check, CATALOGUE))


def missing(names) -> list:
    """Those of these tools that are not there. Faster than check_all(): nothing is asked for its version."""
    wanted = [tool for tool in CATALOGUE if tool.name in names]
    with ThreadPoolExecutor(6) as pool:
        return [tool.name for tool, path in zip(wanted, pool.map(_locate, wanted)) if not path]


# Steps of a scan that find nothing without their tool
STEP_TOOLS = {
    "theHarvester": "theHarvester", "Masscan": "masscan", "HTTPX": "httpx", "Nuclei": "nuclei",
    "SQLi scan": "sqlmap", "DOM XSS": "Chromium", "Param discovery": "arjun", "Dir bruteforce": "gobuster",
    "Screenshots": "gowitness",
}


@lru_cache(maxsize=None)
def missing_tool(step: str) -> str | None:
    """Name of the tool that a step needs and that is not there. Looked up once per scan."""
    tool = next((tool for tool in CATALOGUE if tool.name == STEP_TOOLS.get(step)), None)
    return tool.name if tool and not _locate(tool) else None


# ── Installation ──────────────────────────────────────────────────────────────

class InstallError(RuntimeError):
    pass


def install(name: str, log) -> None:
    """Install one tool of the catalogue. Raises InstallError with a reason for the user."""
    tool = next((tool for tool in CATALOGUE if tool.name == name), None)
    if tool is None:
        raise InstallError(f"Unknown tool: {name}")
    way = _way(tool)
    if way is None:
        raise InstallError(_manual(tool))
    if isinstance(way, Download):
        BIN_DIR.mkdir(exist_ok=True)
        # On the same disk as its destination, and removed whatever happens
        with tempfile.TemporaryDirectory(prefix=".install-", dir=BIN_DIR, ignore_cleanup_errors=True) as folder:
            file = _download(way, Path(folder), log)
            if isinstance(way, Installer):
                _run_installer(file, log)
            else:
                _place(file, tool.commands[0] if tool.commands else tool.name.lower(), log, way.executable)
    elif isinstance(way, Pip):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "requirements.txt"
            file.write_text("\n".join(way.requirements), encoding="utf-8")
            run_logged([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-deps",
                   "--require-hashes", "-r", str(file)], log)
    elif isinstance(way, Chromium):
        run_logged([sys.executable, "-m", "playwright", "install", "chromium"], log)
    elif isinstance(way, Apt):
        script = f"apt-get install -y {way.package}"
        if way.capabilities:
            script += (' && setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip '
                       f'"$(command -v {way.package})"')
        run_logged(["pkexec", "sh", "-c", script], log)
    elif isinstance(way, Git):
        _clone(way, log)
    log(f"Checking {tool.name}")
    if not check(tool)["installed"]:
        raise InstallError(f"{tool.name} was installed but does not start. An antivirus may have blocked it.")


def _download(way: Download, folder: Path, log) -> Path:
    file = folder / way.url.rsplit("/", 1)[1]
    log(f"Downloading {way.url}")
    digest = hashlib.sha256()
    done = step = 0
    try:
        with urllib.request.urlopen(way.url, timeout=30) as source, open(file, "wb") as target:
            total = int(source.headers.get("Content-Length") or 0)
            while chunk := source.read(1 << 18):
                target.write(chunk)
                digest.update(chunk)
                done += len(chunk)
                if total and done * 10 // total > step:
                    step = done * 10 // total
                    log(f"{step * 10}%")
    except OSError as e:
        raise InstallError(f"The download failed: {getattr(e, 'reason', None) or e}") from None
    if digest.hexdigest() != way.sha256:
        raise InstallError("The downloaded file is not the expected one. Nothing was installed.")
    log("Checksum verified")
    return file


def _place(file: Path, command: str, log, inside=""):
    """Take the executable, and the libraries next to it, out of the archive."""
    executable = command + (".exe" if WINDOWS else "")
    inside = inside or executable
    staged = file.parent / "files"
    staged.mkdir()
    if file.name.endswith((".zip", ".tar.gz")):
        opened = zipfile.ZipFile(file) if file.suffix == ".zip" else tarfile.open(file)
        with opened as archive:
            if isinstance(archive, zipfile.ZipFile):
                members = {i.filename: lambda i=i: archive.open(i) for i in archive.infolist() if not i.is_dir()}
            else:
                members = {i.name: lambda i=i: archive.extractfile(i) for i in archive.getmembers() if i.isfile()}
            for name, read in members.items():
                base = re.split(r"[\\/]", name)[-1]  # never a path of the archive
                if base == inside or base.lower().endswith(".dll"):
                    with read() as source, open(staged / (executable if base == inside else base), "wb") as target:
                        shutil.copyfileobj(source, target)
    else:
        file.rename(staged / executable)
    if not (staged / executable).exists():
        raise InstallError(f"{inside} was not found in the archive.")
    (staged / executable).chmod(0o755)
    try:
        for item in staged.iterdir():
            os.replace(item, BIN_DIR / item.name)
    except PermissionError:
        raise InstallError(f"{command} is in use. Wait for the running scan to end, then try again.") from None
    log(f"Installed in {BIN_DIR}")


def _run_installer(file: Path, log):
    log("Follow the steps of the installer that just opened")
    # The path goes through the environment: nothing to quote
    code = run_logged(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                  "try { exit (Start-Process -FilePath $env:AUTORECON_SETUP -Verb RunAs -Wait -PassThru).ExitCode } "
                  "catch { exit 1223 }"],
                 log, env={**os.environ, "AUTORECON_SETUP": str(file)}, check=False)
    if code:
        raise InstallError("The installer was cancelled or did not finish.")


def _clone(way: Git, log):
    target = ROOT / way.folder
    if target.exists():
        raise InstallError(f"{target} exists but is incomplete. Remove it, then try again.")
    with tempfile.TemporaryDirectory(prefix=".install-", dir=ROOT, ignore_cleanup_errors=True) as folder:
        copy = Path(folder) / way.folder
        run_logged(["git", "clone", "--no-checkout", way.url, str(copy)], log)
        run_logged(["git", "-C", str(copy), "checkout", "--detach", way.commit], log)
        copy.rename(target)


def run_logged(command: list, log, env=None, check=True) -> int:
    """Run a command and log its output. The reason of a failure is its last error, or its last line."""
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               env=env)
    last = error = ""
    for raw in process.stdout:
        # A progress bar rewrites its line: only its last state counts
        line = _ANSI.sub("", raw.decode("utf-8", "replace")).rstrip().split("\r")[-1].strip()
        if line:
            last = line
            log(line)
            if line.lower().startswith("error:"):
                error = line[6:].strip()
    code = process.wait()
    if check and code:
        raise InstallError(error or last or f"The command failed with code {code}.")
    return code
