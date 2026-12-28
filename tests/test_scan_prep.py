import sys
from pathlib import Path

import pytest

from core import sqli_scan
from core.scan_prep import prepare_output_dir, safe_name


def test_safe_name():
    assert safe_name("Client été/2") == "Client__t__2"
    for bad in ("", "..", ".", "..."):
        with pytest.raises(ValueError):
            safe_name(bad)


def test_a_dotted_target_never_touches_the_parent_folder(tmp_path):
    client = tmp_path / "acme"
    client.mkdir()
    (tmp_path / "other-client").mkdir()
    with pytest.raises(ValueError):
        prepare_output_dir(client, "..")
    assert (tmp_path / "other-client").exists()


def test_a_failed_archive_keeps_the_previous_scan(tmp_path, monkeypatch):
    out = tmp_path / "acme" / "example.com"
    out.mkdir(parents=True)
    (out / "report.json").write_text("{}")

    def full_disk(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr("zipfile.ZipFile.write", full_disk)
    with pytest.raises(OSError):
        prepare_output_dir(tmp_path / "acme", "example.com")
    assert (out / "report.json").exists()


def test_sqlmap_script_runs_with_python():
    assert sqli_scan._sqlmap_cmd("C:/Tools/sqlmap/sqlmap.py") == [sys.executable, "C:/Tools/sqlmap/sqlmap.py"]
    assert sqli_scan._sqlmap_cmd("/usr/bin/sqlmap") == ["/usr/bin/sqlmap"]


def test_sqlmap_found_in_path_is_a_full_path(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/x/sqlmap.py" if name == "sqlmap.py" else None)
    assert sqli_scan._find_sqlmap() == "/x/sqlmap.py"
