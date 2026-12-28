import functools
import hashlib
import http.server
import io
import os
import sys
import tarfile
import threading
import zipfile

import pytest

from core import tools

EXE = ".exe" if os.name == "nt" else ""


@pytest.fixture
def server(tmp_path):
    folder = tmp_path / "www"
    folder.mkdir()

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *_):
            pass
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(folder)))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield folder, f"http://127.0.0.1:{httpd.server_port}/"
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def catalogue(monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "BIN_DIR", tmp_path / "bin")
    monkeypatch.setattr(tools.platform, "machine", lambda: "x86_64")

    def use(way, find=lambda: "found", **options):
        tool = tools.Tool("Fake", "Tests", ("fake",), windows=way, linux=way, find=find, **options)
        monkeypatch.setattr(tools, "CATALOGUE", [tool])
        return tmp_path / "bin"
    return use


def archive(path, files):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
    else:
        with tarfile.open(path, "w:gz") as t:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("name", ["tool.zip", "tool.tar.gz"])
def test_install_takes_only_the_executable(server, catalogue, name):
    folder, url = server
    digest = archive(folder / name, {f"pack/fake{EXE}": b"program", "pack/crypto.dll": b"library",
                                     "README.md": b"text", "../../outside.dll": b"library"})
    bin_dir = catalogue(tools.Download(url + name, digest, 1))
    log = []
    tools.install("Fake", log.append)
    assert sorted(p.name for p in bin_dir.iterdir()) == ["crypto.dll", f"fake{EXE}", "outside.dll"]
    assert (bin_dir / f"fake{EXE}").read_bytes() == b"program"
    assert "Checksum verified" in log


def test_the_executable_may_have_another_name_in_the_archive(server, catalogue):
    folder, url = server
    digest = archive(folder / "tool.zip", {"fake-ng.exe": b"program", "fake-ng.pdb": b"symbols", "a.dll": b"library"})
    bin_dir = catalogue(tools.Download(url + "tool.zip", digest, 1, "fake-ng.exe"))
    tools.install("Fake", lambda _: None)
    assert sorted(p.name for p in bin_dir.iterdir()) == ["a.dll", f"fake{EXE}"]


def test_a_changed_file_is_not_installed(server, catalogue):
    folder, url = server
    archive(folder / "tool.zip", {f"fake{EXE}": b"something else"})
    bin_dir = catalogue(tools.Download(url + "tool.zip", "0" * 64, 1))
    with pytest.raises(tools.InstallError, match="not the expected one"):
        tools.install("Fake", lambda _: None)
    assert list(bin_dir.iterdir()) == []


def test_failures_are_explained(server, catalogue):
    _, url = server
    catalogue(tools.Download(url + "missing.zip", "0" * 64, 1))
    with pytest.raises(tools.InstallError, match="download failed"):
        tools.install("Fake", lambda _: None)
    with pytest.raises(tools.InstallError, match="Unknown tool"):
        tools.install("rm", lambda _: None)
    catalogue(None, manual="Do it yourself.")
    with pytest.raises(tools.InstallError, match="Do it yourself"):
        tools.install("Fake", lambda _: None)


def test_a_tool_that_does_not_start_is_reported(server, catalogue):
    folder, url = server
    digest = archive(folder / "tool.zip", {f"fake{EXE}": b"program"})
    catalogue(tools.Download(url + "tool.zip", digest, 1), find=lambda: None)
    with pytest.raises(tools.InstallError, match="does not start"):
        tools.install("Fake", lambda _: None)


def test_the_output_of_a_command_is_shown_and_explains_a_failure():
    code = ("import sys; w = sys.stdout.buffer.write\n"
            r"w(b'Collecting a\r\n 10%\r 100%\r\nERROR: No space left\r\n\r\nCheck the disk.\r\n'); sys.exit(1)")
    log = []
    with pytest.raises(tools.InstallError, match="^No space left$"):
        tools.run_logged([sys.executable, "-c", code], log.append)
    assert log == ["Collecting a", "100%", "ERROR: No space left", "Check the disk."]


def test_pip_only_accepts_the_known_files(catalogue, monkeypatch):
    calls = []

    def call(command, log, **_):
        calls.append((command, open(command[-1]).read()))
    monkeypatch.setattr(tools, "run_logged", call)
    catalogue(tools._ARJUN)
    tools.install("Fake", lambda _: None)
    command, requirements = calls[0]
    assert command[0] == sys.executable and "--require-hashes" in command and "--no-deps" in command
    assert all("==" in line and "--hash=sha256:" in line for line in requirements.splitlines())


def test_the_python_httpx_is_not_the_scanner(monkeypatch, tmp_path):
    scripts, others = tmp_path / "scripts", tmp_path / "others"
    for folder in (scripts, others):
        folder.mkdir()
        (folder / f"httpx{EXE}").write_text("")
        (folder / f"httpx{EXE}").chmod(0o755)
    monkeypatch.setattr(sys, "executable", str(scripts / "python"))
    monkeypatch.setenv("PATH", str(scripts))
    assert tools.find_httpx() is None
    monkeypatch.setenv("PATH", os.pathsep.join([str(scripts), str(others)]))
    assert os.path.dirname(tools.find_httpx()) == str(others)


def test_versions(monkeypatch):
    monkeypatch.setattr(tools, "_run", lambda command: "Nmap version 7.95 ( https://nmap.org )")
    tool = tools.Tool("Nmap", "", version=("--version",), pattern=r"Nmap version (\S+)", find=lambda: "nmap")
    assert tools.check(tool)["version"] == "7.95"
    other = tools.Tool("Other", "", version=("--version",), pattern="Other (.+)", strict=True, find=lambda: "x",
                       manual="Help")
    assert tools.check(other)["installed"] is False and tools.check(other)["manual"] == "Help"


def test_every_download_is_pinned():
    for tool in tools.CATALOGUE:
        for way in (tool.windows, tool.linux):
            if isinstance(way, tools.Download):
                assert way.url.startswith("https://") and "latest" not in way.url
                assert len(way.sha256) == 64 and int(way.sha256, 16)
            if isinstance(way, tools.Pip):
                assert all("==" in r and "--hash=sha256:" in r for r in way.requirements)
    assert [tool.name for tool in tools.CATALOGUE if tool.required] == ["Nmap"]


def test_a_step_without_its_tool_is_skipped(monkeypatch):
    from core import events, utils_timer
    seen = []
    monkeypatch.setattr(events, "emit", lambda kind, **data: seen.append((data["state"], data.get("reason"))))
    monkeypatch.setattr(utils_timer, "missing_tool", lambda step: "gobuster" if step == "Dir bruteforce" else None)
    for step in ("Dir bruteforce", "Nmap"):
        with utils_timer.step_timer("", host="h", step=step):
            pass
    assert seen == [("running", None), ("skipped", "gobuster is not installed"), ("running", None), ("done", None)]
    assert set(tools.STEP_TOOLS.values()) <= {tool.name for tool in tools.CATALOGUE}
