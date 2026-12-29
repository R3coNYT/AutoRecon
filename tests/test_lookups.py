"""Cloud storage and Shodan: what is asked, and what is kept from the answers."""
import pytest

from core import cloud_buckets, risk_score, shodan_lookup
from core.cloud_buckets import owner_names, references, run_cloud_bucket_detection

LISTING = b"<ListBucketResult><Key>%s</Key></ListBucketResult>"


@pytest.fixture
def cloud(monkeypatch):
    """The storage spaces that exist, by address: (status, body)."""
    spaces, asked = {}, []

    def look(url, _timeout):
        asked.append(url)
        status, body = spaces.get(url, (404, b""))
        return {"status": status, "body": body, "missing": b"NoSuchBucket" in body, "public": status == 200 and b"<ListBucketResult" in body}
    monkeypatch.setattr(cloud_buckets, "_look", look)
    return spaces, asked


@pytest.mark.parametrize("domain, names", [
    ("app.acme-shop.fr", ("acme-shop", "acme-shop.fr")), ("www.acme.co.uk", ("acme", "acme.co.uk")), ("192.0.2.1", ("", "")), ("localhost", ("", ""))])
def test_the_name_of_the_owner(domain, names):
    assert owner_names(domain) == names


def test_common_words_are_never_guessed(cloud):
    _, asked = cloud
    run_cloud_bucket_detection("app.acme.fr")
    assert asked and all("acme" in url for url in asked)


def test_a_guessed_storage_needs_a_proof(cloud):
    spaces, asked = cloud
    spaces["https://acme.s3.amazonaws.com/"] = (200, LISTING % b"holidays.jpg")
    spaces["https://acme-data.s3.amazonaws.com/"] = (403, b"AccessDenied")
    spaces["https://storage.googleapis.com/acme-backup/"] = (200, LISTING % b"www.acme.fr.zip")
    tried = set()
    found = run_cloud_bucket_detection("app.acme.fr", guessed=tried)
    assert [(b["url"], b["source"], b["own"]) for b in found] == [("https://storage.googleapis.com/acme-backup/", "enumeration", True)]
    count = len(asked)
    assert run_cloud_bucket_detection("www.acme.fr", guessed=tried) == [] and len(asked) == count  # once per domain


def test_the_storage_that_a_site_uses_is_reported(cloud):
    spaces, asked = cloud
    spaces["https://acme-media.s3.eu-west-3.amazonaws.com/"] = (200, LISTING % b"a.jpg")
    spaces["https://old.s3.amazonaws.com/"] = (404, b"NoSuchBucket")
    texts = {"https://acme.fr/": '<img src="https://acme-media.s3.eu-west-3.amazonaws.com/a.jpg">',
             "https://acme.fr/a.js": r'{"u":"https:\/\/old.s3.amazonaws.com\/x"}'}
    found = {b["bucket_name"]: b for b in run_cloud_bucket_detection("acme.fr", texts, guess=False)}
    assert found["acme-media"]["public"] and found["acme-media"]["own"] and found["acme-media"]["found_in"] == "https://acme.fr/"
    assert found["old"]["missing"] and not found["old"]["own"] and len(asked) == 2


def test_addresses_of_the_providers():
    text = """https://storage.googleapis.com/a-b/x.js https://s3.eu-west-1.amazonaws.com/path-style/y https://acct1.blob.core.windows.net/c
              https://firebasestorage.googleapis.com/v0/b/app-1.appspot.com/o/z https://files.s3.gra.io.cloud.ovh.net/ https://x.example/s3.html"""
    assert [(provider, name) for provider, name, _ in references(text)] == [
        ("s3", "path-style"), ("gcs", "a-b"), ("firebase", "app-1.appspot.com"), ("azure", "acct1"), ("ovh", "files")]


def test_the_storage_of_others_does_not_raise_the_risk():
    guessed = {"cloud_buckets": [{"url": "x", "public": True, "source": "enumeration"}], "js_secrets": [{"type": "Internal Endpoint"}]}
    assert risk_score.compute_risk_score(guessed)["score"] == 0
    assert risk_score.compute_risk_score({"cloud_buckets": [{"public": True, "own": True}]})["score"] == 25


class Refusing:
    def __init__(self, key):
        pass

    def host(self, ip):
        raise Exception("Requires membership or higher to access")


@pytest.mark.parametrize("record, end", [({"open_ports": [443]}, "used instead"), (None, "nothing about this address")])
def test_the_free_plan_of_shodan_falls_back_to_its_public_database(monkeypatch, record, end):
    monkeypatch.setattr(shodan_lookup, "shodan_lib", type("lib", (), {"Shodan": Refusing}))
    monkeypatch.setattr(shodan_lookup, "_public", lambda ip, timeout: record)
    problems = []
    found = shodan_lookup.run_shodan_lookup(["192.0.2.1"], "key", problem=problems.append)
    assert found == ({"192.0.2.1": record} if record else {})
    assert len(problems) == 1 and "membership" in problems[0] and problems[0].endswith(end)


def test_shodan_without_a_key(monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.setattr(shodan_lookup, "_public", lambda ip, timeout: {"open_ports": [80]})
    problems = []
    assert shodan_lookup.run_shodan_lookup(["192.0.2.1"], problem=problems.append) and not problems
