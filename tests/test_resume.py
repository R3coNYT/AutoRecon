"""Finishing a scan that was interrupted."""
import json

import pytest

import core.orchestrator as orchestrator
import main
from core import app_bridge, events, scan_prep

TARGET = "192.0.2.0/29"
ALL = [f"192.0.2.{n}" for n in range(1, 5)]


@pytest.fixture
def interrupted(offline, monkeypatch, tmp_path):
    """A scan of four hosts, stopped after two of them. Returns its folder and the hosts that the next scans analyse."""
    out = tmp_path / "results" / "acme" / "192.0.2.0_29"
    analysed, real = [], orchestrator._analyze_subdomain
    monkeypatch.setattr(orchestrator, "discover_hosts", lambda ranges: list(ALL))

    def stopped(sub, *args, **options):
        if sub in ALL[2:]:
            raise KeyboardInterrupt
        return real(sub, *args, **options)
    monkeypatch.setattr(orchestrator, "_analyze_subdomain", stopped)
    with pytest.raises(KeyboardInterrupt):
        main.main(["-t", TARGET, "--output-dir", str(out), "--threads", "2", "--no-xss", "--max-pages", "7", "--nmap-args=-p 80", "--pdf"])

    def followed(sub, *args, **options):
        analysed.append((sub, args, options))
        return real(sub, *args, **options)
    monkeypatch.setattr(orchestrator, "_analyze_subdomain", followed)
    monkeypatch.setattr(orchestrator, "discover_hosts", lambda ranges: pytest.fail("the hosts are already known"))
    return out, analysed


def read(out):
    return json.loads((out / "report.json").read_text(encoding="utf-8"))


def test_only_the_missing_hosts_are_scanned(interrupted):
    out, analysed = interrupted
    before = read(out)
    assert before["partial"] and set(before["subdomains"]) == set(ALL[:2]) and before["resume"]["hosts"] == ALL
    before["subdomains"][ALL[0]]["cms"] = ["Kept as it was"]
    (out / "report.json").write_text(json.dumps(before))
    told = []
    events.subscribe(told.append)
    try:
        main.main(["-t", TARGET, "--output-dir", str(out), "--resume"])
    finally:
        events.subscribe(None)
    after = read(out)
    assert sorted(sub for sub, *_ in analysed) == ALL[2:]
    assert list(after["subdomains"]) == ALL and "partial" not in after and "resume" not in after
    assert after["subdomains"][ALL[0]]["cms"] == ["Kept as it was"]
    assert [e["host"] for e in told if e["type"] == "host_done"][:2] == ALL[:2]
    # The options are those of the first scan
    _, args, options = analysed[0]
    assert args[2] == 7 and args[7] is False and options["nmap_mode"] == "custom" and options["nmap_custom_args"] == "-p 80"
    assert after["nmap"] == before["nmap"] and (out / "report.pdf").exists()
    assert not (out / "backup").exists()


def test_a_host_excluded_since_is_left_out(interrupted, tmp_path):
    out, analysed = interrupted
    scope = tmp_path / "scope.txt"
    scope.write_text(f"Out of scope\n{ALL[3]}\n")
    main.main(["-t", TARGET, "--output-dir", str(out), "--resume", "--scope", str(scope)])
    assert [sub for sub, *_ in analysed] == [ALL[2]] and list(read(out)["subdomains"]) == ALL[:3]


def test_what_cannot_be_finished(interrupted, tmp_path):
    out, _ = interrupted
    with pytest.raises(SystemExit, match="is about"):
        main.main(["-t", "192.0.2.9", "--output-dir", str(out), "--resume"])
    main.main(["-t", TARGET, "--output-dir", str(out), "--resume"])
    for folder in (out, tmp_path / "nothing"):
        with pytest.raises(SystemExit):
            main.main(["-t", TARGET, "--output-dir", str(folder), "--resume"])


def test_the_app_finishes_it_with_the_same_options(interrupted, monkeypatch):
    out, _ = interrupted
    monkeypatch.setattr(app_bridge, "RESULTS_DIR", out.parent.parent)
    request = app_bridge.validate_request({"action": "scan", "client": "acme", "target": TARGET, "resume": True})
    assert (request["nmapMode"], request["nmapArgs"]) == ("custom", "-p 80")
    assert request["options"]["xss"] is False and request["options"]["sqli"] and request["options"]["pdf"]
    assert app_bridge._cli_args(request, out)[-1] == "--resume"
    with pytest.raises(ValueError, match="no report"):
        app_bridge.validate_request({"action": "scan", "client": "acme", "target": "a.example", "resume": True})
