import os

import pytest

from core import settings


@pytest.fixture
def folder(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(settings, "PDF_DIR", tmp_path / "personalize_pdf")
    return tmp_path


def read_like_the_cli(path):
    from dotenv import dotenv_values
    return dotenv_values(path)


def test_the_rest_of_the_file_is_kept(folder):
    (folder / ".env").write_text("# my notes\nOTHER=1\nenable_ai=false\n\nSHODAN_API_KEY=abc\nENABLE_AI=false\n", "utf-8")
    settings.save_settings({"ai": True})
    assert (folder / ".env").read_text("utf-8") == \
        "# my notes\nOTHER=1\nENABLE_AI=true\n\nSHODAN_API_KEY=abc\nENABLE_AI=true\n"
    assert [p.name for p in folder.iterdir()] == [".env"]


@pytest.mark.parametrize("args", [
    "", "-sV -p 1-100", "--script-args 'user=a b'", '--script "http-*" # all', "-oN C:\\new\\table.txt", "a=$HOME",
])
def test_nmap_arguments_are_read_back_as_typed(folder, args):
    saved = settings.save_settings({"nmapMode": "custom", "nmapArgs": args})
    assert (saved["nmapMode"], saved["nmapArgs"]) == ("custom", args)
    assert read_like_the_cli(folder / ".env")["CUSTOM_NMAP_ARGS"] == args


@pytest.mark.parametrize("changes", [
    {"nmapArgs": "-sV\nENABLE_AI=true"}, {"nmapArgs": "'open"}, {"nmapArgs": "a=${PATH}"}, {"nmapMode": "fast"}, {"openaiKey": "a b"},
    {"openaiModel": "x\ny"}, {"claudeKey": "a b"}, {"aiProvider": "other"}, {"language": "french\r\nX=1"}, {"shodanKey": "a\nB=1"},
])
def test_bad_values_change_nothing(folder, changes):
    (folder / ".env").write_text("OTHER=1\n", "utf-8")
    with pytest.raises(ValueError):
        settings.save_settings({"ai": True, **changes})
    assert (folder / ".env").read_text("utf-8") == "OTHER=1\n"


def test_keys_are_never_returned(folder):
    saved = settings.save_settings({"shodanKey": " shodan-secret ", "openaiKey": "sk-secret"})
    assert saved["shodanKey"] is True and saved["openaiKey"] is True
    assert "secret" not in str(settings.read_settings())
    assert read_like_the_cli(folder / ".env")["SHODAN_API_KEY"] == "shodan-secret"
    assert settings.save_settings({"openaiKey": ""})["openaiKey"] is False
    assert settings.read_settings()["shodanKey"] is True


def test_both_ais_keep_their_key_and_model_but_one_is_used(folder):
    settings.save_settings({"openaiKey": "sk-secret", "claudeKey": "sk-ant-secret", "openaiModel": "gpt-5"})
    saved = settings.save_settings({"aiProvider": "claude", "claudeModel": "claude-sonnet-5-6"})
    assert saved["openaiKey"] is saved["claudeKey"] is True and "secret" not in str(saved)
    assert (saved["aiProvider"], saved["openaiModel"], saved["claudeModel"]) == ("claude", "gpt-5", "claude-sonnet-5-6")
    env = read_like_the_cli(folder / ".env")
    assert (env["AI_PROVIDER"], env["OPENAI_API_KEY"], env["ANTHROPIC_API_KEY"]) == ("claude", "sk-secret", "sk-ant-secret")
    assert settings.save_settings({"claudeModel": " "})["claudeModel"] == "claude-opus-5-6"


def test_defaults_without_any_file(folder):
    read = settings.read_settings()
    assert (read["nmapMode"], read["ai"], read["language"]) == ("auto", False, "english")
    assert (read["aiProvider"], read["openaiModel"], read["claudeModel"]) == ("openai", "gpt-4o", "claude-opus-5-6")
    assert read["images"] == {"logo": False, "sign": False}


@pytest.mark.skipif(os.name == "nt", reason="Windows files take the rights of their folder")
def test_the_file_is_private(folder):
    settings.save_settings({"openaiKey": "sk-secret"})
    assert (folder / ".env").stat().st_mode & 0o077 == 0


def test_report_name_and_images(folder, monkeypatch):
    from PIL import Image

    from core import report_pdf
    Image.new("RGB", (4000, 10), "red").save(folder / "photo.jpg")
    settings.set_image("logo", str(folder / "photo.jpg"))
    assert settings.save_settings({"name": " Société\nExemple "})["images"]["logo"].startswith("data:image/png;base64,")
    monkeypatch.setattr(report_pdf, "__file__", str(folder / "core" / "report_pdf.py"))
    logo, sign, name = report_pdf._load_personalization()
    assert (logo, sign, name) == (folder / "personalize_pdf" / "logo.png", None, "Société Exemple")
    (folder / "personalize_pdf" / "sign.png").write_text("not an image")
    assert settings.read_settings()["images"]["sign"] is True  # there, but it cannot be shown
    (folder / "fake.png").write_text("not an image")
    with pytest.raises(ValueError):
        settings.set_image("logo", str(folder / "fake.png"))
    with pytest.raises(ValueError):
        settings.set_image("../logo", str(folder / "photo.jpg"))
    assert Image.open(logo).size[0] == 2000
    assert [p.name for p in logo.parent.iterdir() if p.suffix == ".tmp"] == []
