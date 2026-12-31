"""Previous scans, decisions about findings, and what changed between two scans."""
import os
import copy
import json
import zipfile

import pytest
from pypdf import PdfReader

from core import advice, app_api, findings, history, pdf_maps, report_pdf, review, review_menu, settings
from core.scan_prep import keep_previous, prepare_output_dir
from test_cli import Answers
from test_report_pdf import HOST, text_of

SQLI = "acme.example | SQL injection | GET | id | https://acme.example/p"
STEPS = ("Nmap", "HTTPX", "HTTP probe", "Security headers", "Cookies", "SQLi scan", "XSS scan", "Nuclei", "CVE lookup", "CORS check",
         "JS secrets", "DNS audit", "Service checks", "Cloud buckets", "Open redirect", "Crawling", "JWT analysis", "Takeover check")


def scan(day=1, **host):
    """A complete scan of acme.example, where the fields of the host can be replaced."""
    host = {**copy.deepcopy(HOST), "checks": [{"name": name, "state": "done", "seconds": 1} for name in STEPS],
            "pages": [{"url": "https://acme.example/p?id=1"}, {"url": "https://acme.example/api"}], **host}
    return {"input_target": "acme.example", "generated_at": f"2026-12-{day:02}T10:00:00", "nmap": {"mode": "auto", "args": None},
            "subdomains": {"acme.example": host}}


@pytest.fixture(autouse=True)
def english(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(report_pdf, "_load_personalization", lambda: (None, None, "Example Security"))


@pytest.fixture
def folder(tmp_path):
    return make(tmp_path / "results" / "acme", scan(1))


def make(client, report):
    """What a scan does: archive the former one, then write its report."""
    client.mkdir(parents=True, exist_ok=True)
    out = prepare_output_dir(client, "acme.example")
    (out / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return out


def again(folder, report):
    return make(folder.parent, report)


def keys(items):
    return {f["category"] for f in items}


# ── Previous scans ────────────────────────────────────────────────────────────

def test_every_scan_is_kept_and_can_be_read(folder):
    review.decide(folder, SQLI, "confirmed", "Seen")
    again(folder, scan(2))
    again(folder, scan(3))
    assert [one["date"][:10] for one in history.previous(folder)] == ["2026-12-02", "2026-12-01"]
    assert review.decisions(folder)[SQLI]["note"] == "Seen"  # it is about the target, so it stays
    first = history.previous(folder)[1]["id"]
    assert history.read(folder, first)["generated_at"].startswith("2026-12-01")
    with zipfile.ZipFile(folder / "backup" / first) as file:
        assert "review.json" not in file.namelist()
    for wrong in ("../report.json", "none.zip", "", "a/b.zip"):
        with pytest.raises(ValueError):
            history.archive_of(folder, wrong)


def test_a_damaged_archive_is_listed_with_its_problem(folder):
    (folder / "backup").mkdir()
    (folder / "backup" / "acme.example_20260101-101010.zip").write_bytes(b"PK broken")
    with zipfile.ZipFile(folder / "backup" / "ai_acme.example_20260102-101010.zip", "w") as file:
        file.writestr("ai_scan/ai_report.md", "# AI")
    ai, broken = history.previous(folder)
    assert (ai["ai"], ai["error"], ai["date"]) == (True, "This scan has no report.", "2026-01-02T10:10:10")
    assert "damaged" in broken["error"]
    assert review.examine(folder)["changes"] is None


def test_an_archive_that_fails_leaves_nothing_behind(folder, monkeypatch):
    monkeypatch.setattr("zipfile.ZipFile.testzip", lambda self: "report.json")
    with pytest.raises(OSError):
        history.archive(folder)
    assert (folder / "report.json").exists() and list((folder / "backup").iterdir()) == []


def test_main_keeps_the_previous_scan_only_in_the_results(folder, tmp_path):
    other = tmp_path / "mine" / "stuff"
    other.mkdir(parents=True)
    (other / "report.json").write_text("{}")
    for place in (other, folder):
        keep_previous(place, "acme.example", tmp_path / "results")
    assert (other / "report.json").exists() and not (other / "backup").exists()
    assert not (folder / "report.json").exists() and len(history.previous(folder)) == 1


# ── Decisions ─────────────────────────────────────────────────────────────────

def test_a_finding_keeps_its_name_when_details_change():
    before = {f["key"] for f in findings.every(scan())}
    other = scan(sqli_findings=[{"url": "https://ACME.example:443/p?id=99&x=2", "parameter": "id", "method": "GET", "technique": "boolean"}],
                 js_secrets=[{**HOST["js_secrets"][0], "source": "https://acme.example/app.9f2.js"}])
    assert {f["key"] for f in findings.every(other)} == before
    assert not any("AKIA" in key for key in before)


def test_two_proofs_of_one_problem_are_one_finding():
    one = HOST["sqli_findings"][0]
    [f] = [f for f in findings.every(scan(sqli_findings=[one, {**one, "technique": "time-based"}])) if f["category"] == "SQL injection"]
    assert "UNION query" in f["evidence"] and "time-based" in f["evidence"]


def test_decisions_are_kept_for_the_next_scan(folder):
    total = sum(map(review.to_handle, review.examine(folder)["findings"]))
    review.decide(folder, SQLI, "false_positive", "  Tested by hand ")
    again(folder, scan(2))
    known = review.examine(folder)
    f = next(f for f in known["findings"] if f["key"] == SQLI)
    assert (f["state"], f["note"]) == ("false_positive", "Tested by hand")
    assert sum(map(review.to_handle, known["findings"])) == total - 1
    review.decide(folder, SQLI, "", "")
    assert review.decisions(folder) == {}
    with pytest.raises(ValueError):
        review.decide(folder, SQLI, "whatever")
    with pytest.raises(ValueError, match="no longer"):
        review.decide(folder, "unknown", "accepted")


def test_what_became_worse_must_be_reviewed_again(folder):
    known = next(f for f in review.examine(folder)["findings"] if f.get("service") == "mysql 5.7")
    review.decide(folder, known["key"], "accepted", "Old server")
    again(folder, scan(2, cves=[*HOST["cves"], {"id": "CVE-2026-9", "cvss_score": 5, "service": "mysql 5.7", "confirmed": True}]))
    now = next(f for f in review.examine(folder)["findings"] if f["key"] == known["key"])
    assert (now["state"], now["reopened"], now["note"]) == ("", "accepted", "Old server")
    assert [cve["id"] for cve in now["cves"]] == ["CVE-2021-1", "CVE-2026-9"]  # used in real attacks first


def test_unreadable_decisions_are_never_replaced(folder):
    (folder / "review.json").write_text("{ broken")
    known = review.examine(folder)
    assert known["findings"] and "cannot be read" in known["problem"]
    with pytest.raises(ValueError):
        review.decide(folder, SQLI, "accepted")
    assert (folder / "review.json").read_text() == "{ broken"


# ── Comparison ────────────────────────────────────────────────────────────────

def changes(before, now):
    return review.compare(now, before, {})


def test_new_gone_and_known():
    found = changes(scan(1, sqli_findings=[]), scan(2, cors_findings=[]))
    assert list(found["new"].items()) == [(SQLI, None)]
    assert keys(found["gone"]) == {"CORS"} and found["unchecked"] == []
    assert found["known"] == sum(map(review.to_handle, review.reviewed(scan(2, cors_findings=[]), {}))) - 1


def with_step(steps, name, change):
    return [{**step, **change} if step["name"] == name else step for step in steps]


@pytest.mark.parametrize("change, reason", [
    ({"state": "partial", "reason": "Stopped after 120 s"}, "SQLi scan did not finish: Stopped after 120 s"),
    ({"state": "skipped", "reason": "sqlmap is not installed"}, "SQLi scan did not run: sqlmap is not installed"),
    ({"state": "failed"}, "SQLi scan failed"),
    ({"name": "Other"}, "SQLi scan was not part of this scan"),
])
def test_a_check_that_did_not_run_proves_nothing(change, reason):
    now = scan(2, sqli_findings=[])
    host = now["subdomains"]["acme.example"]
    host["checks"] = with_step(host["checks"], "SQLi scan", change)
    found = changes(scan(1), now)
    assert [f["reason"] for f in found["unchecked"]] == [reason] and found["gone"] == []


def test_a_missing_host_page_or_port_proves_nothing():
    empty = {**scan(2), "subdomains": {}}
    assert {f["reason"] for f in changes(scan(1), empty)["unchecked"]} == {"This host was not in this scan"}
    found = changes(scan(1), scan(2, sqli_findings=[], pages=[], login_forms=[]))
    assert [f["reason"] for f in found["unchecked"]] == ["This page was not visited"]
    silent = scan(2, nmap_structured={"open_ports": []}, sqli_findings=[], nuclei=[], cves=[])
    assert "No port answered: the host may be off, or block the scan" in {f["reason"] for f in changes(scan(1), silent)["unchecked"]}


def test_a_closed_port_is_gone_only_when_it_was_looked_at():
    web = {"port": 443, "proto": "tcp", "service": "https"}
    before = scan(1, nmap_structured={"open_ports": [*HOST["nmap_structured"]["open_ports"], web]})
    now = scan(2, nmap_structured={"open_ports": [web]})
    assert "Sensitive port" in keys(changes(before, now)["gone"])
    now["nmap"] = {"mode": "custom", "args": "-p 443"}
    found = changes(before, now)
    assert "Sensitive port" not in keys(found["gone"]) and "Sensitive port" in keys(found["unchecked"])


def test_an_older_scan_is_compared_with_the_one_before_it(folder):
    again(folder, scan(2, sqli_findings=[]))
    again(folder, scan(3))
    second, first = [one["id"] for one in history.previous(folder)]
    assert review.examine(folder)["changes"]["against"] == second
    assert SQLI in review.examine(folder)["changes"]["new"]
    assert SQLI not in review.examine(folder, against=first)["changes"]["new"]
    assert review.examine(folder, second)["changes"]["against"] == first
    assert review.examine(folder, first)["changes"] is None


# ── Advice ────────────────────────────────────────────────────────────────────

def test_advice_is_complete_in_both_languages(tmp_path):
    for category in advice.CATEGORIES:
        for lang in ("en", "fr"):
            known = advice.of(category, lang)
            assert known["meaning"] and known["check"] and len(known["steps"]) >= 2, (category, lang)
    assert set(review._STEPS) == set(advice.CATEGORIES)
    (tmp_path / ".env").write_text("AI_REPORT_LANGUAGE=French\n")
    assert advice.language() == "fr"
    (tmp_path / ".env").write_text("AI_REPORT_LANGUAGE=spanish\n")
    assert advice.language() == "en"


# ── PDF ───────────────────────────────────────────────────────────────────────

def test_the_pdf_has_decisions_changes_and_advice(folder, tmp_path):
    review.refresh_pdf(folder)
    first = text_of(folder / "report.pdf")
    assert "How to fix it" in first and "Check the fix" in first and "$db->prepare" in first and "Set aside" not in first
    again(folder, scan(2, cors_findings=[]))
    (tmp_path / ".env").write_text("AI_REPORT_LANGUAGE=french\n")
    review.decide(folder, SQLI, "accepted", "Until March")
    review.refresh_pdf(folder)
    text = text_of(folder / "report.pdf")
    for expected in ("Since the scan of 1 December 2026", "1 no longer found", "No longer found", "Set aside", "Accepted risk", "Until March",
                     "Comment corriger", "Vérifier la correction"):
        assert expected in text, expected
    titles = [item.title for item in PdfReader(folder / "report.pdf").outline if not isinstance(item, list)]
    assert titles[:3] == ["Summary", "Changes", "Findings"]
    before = (folder / "report.pdf").stat().st_mtime_ns
    review.refresh_pdf(folder)
    assert (folder / "report.pdf").stat().st_mtime_ns == before  # already up to date


def test_a_decision_made_in_the_same_instant_reaches_the_pdf(folder):
    review.refresh_pdf(folder)
    review.decide(folder, SQLI, "false_positive", "Not real")
    for name in ("report.pdf", history.DECISIONS):
        os.utime(folder / name, (1_800_000_000, 1_800_000_000))
    review.refresh_pdf(folder)
    assert "Not real" in text_of(folder / "report.pdf")


def test_a_new_pdf_keeps_the_maps(folder, tmp_path):
    from reportlab.pdfgen import canvas
    drawing = canvas.Canvas(str(tmp_path / "map.pdf"))
    drawing.drawString(100, 500, "The map")
    drawing.save()
    review.refresh_pdf(folder)
    pdf_maps.insert(folder / "report.pdf", tmp_path / "map.pdf").write(folder / "report.pdf")
    review.decide(folder, SQLI, "false_positive", "Not real")
    review.refresh_pdf(folder)
    text = text_of(folder / "report.pdf")
    assert text.count("The map") == 1 and "Not real" in text and text.index("The map") < text.index(report_pdf.PREPARED)


# ── App and terminal ──────────────────────────────────────────────────────────

def test_requests_of_the_app(folder, tmp_path, monkeypatch):
    monkeypatch.setattr(app_api, "ROOT", tmp_path)
    ask = lambda action, **request: app_api.ACTIONS[action]({"id": "acme/acme.example", **request})
    before = app_api.count_findings({})["acme/acme.example"]
    known = json.loads(json.dumps(ask("decide", key=SQLI, state="accepted", note="ok")))
    assert next(f for f in known["findings"] if f["key"] == SQLI)["state"] == "accepted"
    assert app_api.count_findings({})["acme/acme.example"]["critical"] == before["critical"] - 1
    ask("reportPdf")
    assert (folder / "report.pdf").exists()
    for wrong in ("..", "acme/..", "", "acme/../..", "acme/acme.example/backup", "none"):
        with pytest.raises(ValueError):
            app_api.ACTIONS["findings"]({"id": wrong})


def test_review_and_comparison_in_the_terminal(folder, monkeypatch):
    from rich.console import Console
    again(folder, scan(2, cors_findings=[]))
    screen = Console(record=True, width=200, file=open(folder.parent / "out", "w", encoding="utf-8"))
    monkeypatch.setattr(review_menu, "console", screen)
    monkeypatch.setattr(review_menu, "questionary", Answers(SQLI, "accepted", "Until March", None))
    review_menu.review_findings(folder)
    assert review.decisions(folder)[SQLI]["note"] == "Until March"
    previous = history.previous(folder)[0]["id"]
    monkeypatch.setattr(review_menu, "questionary", Answers(previous))
    review_menu.compare_scans(folder)
    monkeypatch.setattr(review_menu, "questionary", Answers(previous, None))
    review_menu.previous_scans(folder)
    text = screen.export_text()
    for expected in ("Use prepared statements", "No longer found", "1 December 2026", "1 set aside by hand"):
        assert expected in text, expected
