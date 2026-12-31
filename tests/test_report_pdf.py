"""The PDF report and the list of findings behind it."""
import json
import re

import pytest
from pypdf import PdfReader

from core import advice, findings, report_pdf


@pytest.fixture(autouse=True)
def nobody(monkeypatch):
    monkeypatch.setattr(report_pdf, "_load_personalization", lambda: (None, None, "Example Security"))


HOST = {
    "resolved_ips": ["203.0.113.10"],
    "checks": [{"name": "Nmap", "state": "done", "seconds": 3}, {"name": "Screenshots", "state": "skipped", "seconds": 0, "reason": "gowitness is not installed"},
               {"name": "Dir bruteforce", "state": "done", "seconds": 1}, {"name": "Dir bruteforce", "state": "partial", "seconds": 2, "reason": "Stopped after 120 s"}],
    "risk": {"score": 85, "level": "HIGH", "reasons": ["Sensitive ports exposed: [3306]", "Sensitive ports exposed: [3306]"]},
    "nmap_structured": {"rdns": "acme.example", "open_ports": [
        {"port": 3306, "proto": "tcp", "service": "mysql", "product": "MySQL", "version": "5.7", "scripts": [{"name": "mysql-info", "output": "Protocol: 10"}]}]},
    "masscan": {"203.0.113.10": [3306, 8443]},
    "httpx": [{"url": "https://acme.example:443", "status_code": 200, "title": "Acme <b>& Co</b>", "tech": ["PHP"]}],
    "http": [{"url": "http://acme.example", "final_url": "http://acme.example/", "status": 200, "headers": {}}],
    "pages": [{"url": "https://acme.example/", "status": 200, "title": "Acme <b>& Co</b> 漢字", "found": "start"},
              {"url": "https://acme.example/contact?a=1&b=2", "status": 200, "title": "Contact", "found": "link", "from": "https://acme.example/"}],
    "web_files": [{"url": "https://acme.example/price.pdf", "status": 200, "type": "application/pdf", "found": "link"},
                  {"url": "https://acme.example/out", "status": 302, "redirects_to": "https://other.example/", "found": "link"}],
    "not_visited": ["https://acme.example/deep"],
    "dir_bruteforce": [{"path": "/backup", "url": "https://acme.example/backup", "status": 403, "size": 10, "redirect": None}],
    "robots_sitemap": {"sitemap_urls": ["https://acme.example/contact?a=1&b=2"], "disallowed_urls": ["https://acme.example/admin"]},
    "sqli_findings": [{"url": "https://acme.example/p?id=1", "parameter": "id", "method": "GET", "technique": "UNION query"}],
    "nuclei": [{"template-id": "x", "info": {"name": "Exposed panel", "severity": "high", "reference": ["https://ref.example/1"]}, "matched-at": "https://acme.example/panel"}],
    "cves": [{"id": "CVE-2021-1", "cvss_score": 9.8, "service": "mysql 5.7", "confirmed": True, "summary": "Bad", "exploited_in_wild": True},
             {"id": "CVE-2021-2", "cvss": {"score": 9.1}, "confirmed": False, "summary": "Maybe"}],
    "js_secrets": [{"type": "AWS Access Key", "match": "AKIAABCDEFGHIJKLMNOP", "source": "https://acme.example/app.js"}],
    "login_forms": [{"page": "https://acme.example/login", "action": "", "method": "post"}],
    "cors_findings": [{"url": "https://acme.example/api", "origin_sent": "https://evil.com", "acao": "https://evil.com", "credentials_allowed": True, "severity": "HIGH"}],
    "service_checks": {"redis": {"checked": True, "warning": "Redis accessible without authentication"}},
    "dns_audit": {"zone_transfer": {"nameservers": ["ns1.acme.example"], "vulnerable": False},
                  "email_security": {"spf": {"present": False, "warning": "No SPF record"}, "dmarc": {"present": True, "record": "v=DMARC1; p=reject"}}},
    "cloud_buckets": [{"url": "https://acme.s3.amazonaws.com/", "public": False, "source": "enumeration"}],
    "theharvester": {"emails": ["a@acme.example"], "subdomains": ["www.acme.example"]},
    "tls": {"protocol": "TLSv1.3", "trusted": False, "trust_error": "self-signed certificate", "cert_subject": [[["commonName", "acme.example"]]], "san": ["acme.example"]},
}


def text_of(path):
    return " ".join(" ".join((page.extract_text() or "").split()) for page in PdfReader(path).pages)


def write(tmp_path, hosts, **more):
    path = tmp_path / "report.pdf"
    report_pdf.write_pdf({"input_target": "acme.example", "generated_at": "2026-12-21T16:42:00", "subdomains": hosts, **more}, path)
    return path


def test_everything_found_is_in_the_report(tmp_path):
    text = text_of(write(tmp_path, {"acme.example": HOST}))
    for expected in (
        "21 December 2026, 16:42", "Example Security", "High 85",
        "/contact?a=1&b=2", "Contact", "/price.pdf", "application/pdf", "Redirects to https://other.example/", "/deep", "Not visited",
        "/backup", "/admin", "Acme <b>& Co</b>", "link, sitemap".title(),
        "SQL injection in “id”", "Exposed panel", "https://ref.example/1", "CVE-2021-1", "Used in real attacks", "Redis accessible",
        "with the session of the visitor", "mysql-info", "not confirmed by Nmap: 8443", "https://acme.example/login", "a@acme.example",
        "www.acme.example", "No SPF record", "v=DMARC1; p=reject", "self-signed certificate", "gowitness is not installed",
        "Stopped after 120 s", report_pdf.PREPARED,
    ):
        assert expected in text, expected
    assert "acme.s3.amazonaws.com" not in text  # a guessed name proves nothing
    assert "AKIAABCDEFGHIJKLMNOP" not in text  # a report travels: it must not carry usable secrets
    assert text.count("Sensitive ports exposed: 3306") == 1


def test_the_scope_is_in_the_report(tmp_path):
    scope = {"targets": ["https://acme.example/shop"], "technologies": ["PostgreSQL 18"], "outOfScope": ["https://status.acme.example/", "OVH"],
             "rules": ["Load tests"], "forbidden": ["No order with someone else's email"], "skipped": [{"host": "status.acme.example", "reason": "Excluded"}],
             "credentials": [{"url": "https://acme.example/login", "login": "demo", "state": "failed", "reason": "The password was refused"}]}
    text = text_of(write(tmp_path, {"acme.example": HOST}, scope=scope))
    for expected in ("https://acme.example/shop", "PostgreSQL 18", "OVH", "Left out by the scan: load tests.", "No order with", "demo", "The password was refused", "Excluded"):
        assert expected in text, expected
    assert "Known technologies" not in text_of(write(tmp_path, {"acme.example": HOST}))
    write(tmp_path, {"acme.example": HOST}, scope={})


def test_answers_of_nuclei_and_storage_are_joined():
    header = lambda name, port: {"template-id": "h", "matcher-name": name, "info": {"name": "Missing headers", "severity": "info"}, "matched-at": f"http://a:{port}"}
    storage = [{"url": "g", "public": True, "source": "enumeration", "bucket_name": "guess"},
               {"url": "u", "public": True, "source": "page_reference", "bucket_name": "vendor", "own": False, "found_in": "http://a/"},
               {"url": "m", "public": False, "missing": True, "source": "page_reference", "bucket_name": "old"}]
    found = findings.collect({"nuclei": [header("csp", 80), header("hsts", 80), header("csp", 443)], "cloud_buckets": storage})
    assert [(f["severity"], f["title"]) for f in found] == [
        ("high", "Storage “old” no longer exists"), ("medium", "Public storage “vendor”"),
        ("info", "Missing headers (csp, hsts)"), ("info", "Missing headers (csp)")]


def test_page_numbers_links_and_bookmarks(tmp_path):
    reader = PdfReader(write(tmp_path, {"acme.example": HOST, "empty.example": {}}))
    titles = [item.title for item in reader.outline if not isinstance(item, list)]
    assert titles == ["Summary", "Findings", "acme.example", "empty.example", "About this report"]
    page = reader.get_destination_page_number(next(i for i in reader.outline if getattr(i, "title", "") == "acme.example")) + 1
    summary = " ".join(reader.pages[1].extract_text().split())
    assert re.search(rf"acme\.example High 85 1 \d+ \d+ {page}\b", summary), summary


@pytest.mark.parametrize("hosts", [{}, {"h": {}}, {"h": {"pages": None, "risk": None, "nmap_structured": {"error": "[nmap_error] timed out"}}},
                                   {"h": {"dns_audit": "odd", "httpx": [{"url": None}], "tls": {"error": "x"}, "cves": [{}]}}])
def test_empty_old_or_odd_reports(tmp_path, hosts):
    assert report_pdf.PREPARED in text_of(write(tmp_path, hosts, partial=True))


def test_a_large_network(tmp_path):
    many = {**HOST, "pages": [{"url": f"https://acme.example/{'long-' * 40}{i}", "status": 200, "title": "T" * 200} for i in range(700)],
            "cves": [{"id": f"CVE-2020-{i}", "cvss_score": 5, "service": "x", "description": "word " * 300} for i in range(200)]}
    text = text_of(write(tmp_path, {"big": many, **{f"192.0.2.{i}": {"resolved_ips": [f"192.0.2.{i}"]} for i in range(1, 60)}}))
    assert "more in report.json" in text and "CVE-2020-199" in text


def test_findings_are_sorted_and_unique():
    found = findings.collect({**HOST, "sqli_findings": HOST["sqli_findings"] * 2})
    ranks = [findings.SEVERITIES.index(f["severity"]) for f in found]
    assert ranks == sorted(ranks) and sum(f["category"] == "SQL injection" for f in found) == 1
    assert {f["category"] for f in found} <= set(advice.CATEGORIES)
    assert len({f["key"] for f in found}) == len(found)
    unsure = next(f for f in found if f["title"] == "1 known vulnerability in the detected software")
    assert (unsure["severity"], unsure["confirmed"]) == ("medium", False)


def test_site_map_joins_every_source():
    entries = {e["url"]: e for e in findings.site_map(HOST)}
    assert entries["https://acme.example/contact?a=1&b=2"]["found"] == ["link", "sitemap"]
    assert "status" not in entries["https://acme.example/deep"]
    assert len([url for url in entries if url == "https://acme.example/"]) == 1  # also known as :443


def test_the_report_can_be_read_back(tmp_path):
    host = json.loads(json.dumps(HOST))
    assert findings.collect(host) == findings.collect(HOST)


def test_attaching_a_map_keeps_links_and_the_signature_last(tmp_path):
    from reportlab.pdfgen import canvas

    from plugins.mapping.pdf_merge import merge_mapping_into_recon_pdf
    recon, drawing = write(tmp_path, {"acme.example": {**HOST, "theharvester": {"emails": ["author@acme.example"]}}}), tmp_path / "map.pdf"
    c = canvas.Canvas(str(drawing))
    c.drawString(100, 500, "The map")
    c.save()
    before = len(PdfReader(recon).pages)
    merge_mapping_into_recon_pdf(recon, drawing)
    reader = PdfReader(recon)
    assert len(reader.pages) == before + 1
    assert "The map" in reader.pages[before - 1].extract_text()
    assert report_pdf.PREPARED in " ".join(reader.pages[before].extract_text().split())
    assert f"Page {before + 1}" in reader.pages[before].extract_text()
    assert [i.title for i in reader.outline if not isinstance(i, list)][0] == "Summary"
