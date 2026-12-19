"""
OSINT feed refresher (`packetiq feeds update`).

This module writes the files the IOC matcher later reads, so a normalizer that
quietly drops or mangles rows would degrade detection with no visible error. It
talks to external services, which is why nothing here touches the network: every
response is supplied by the test.

The behaviour that matters is "a failed feed leaves the previous copy intact" —
a refresh must never be able to blank out working intel. Since 21 Oct 2026 the
two abuse.ch API feeds (ThreatFox, MalwareBazaar) need an Auth-Key; without one
they are *skipped*, not errored, and the bundled snapshot is kept.
"""

import json
import types

import pytest

from packetiq.enrichment import update as upd


@pytest.fixture
def cache(tmp_path, monkeypatch):
    d = tmp_path / "feeds"
    monkeypatch.setattr(upd, "cache_dir", lambda: d)
    return d


@pytest.fixture(autouse=True)
def _default_gates(monkeypatch):
    """By default: no abuse.ch key (auth feeds skip) and NetAPI off. Individual
    tests override these to exercise the authenticated / opt-in paths."""
    monkeypatch.setattr(upd, "get_auth_key", lambda: None)
    monkeypatch.setattr(upd, "netapi_enabled", lambda: False)


def _fake_requests(monkeypatch, get_handler=None, post_handler=None):
    """Replace requests with get/post handlers returning response-like objects."""
    ns = types.SimpleNamespace(
        get=get_handler or (lambda url, **kw: _ok("")),
        post=post_handler or (lambda url, **kw: _ok("")),
    )
    monkeypatch.setattr(upd, "requests", ns)


def _ok(text):
    return types.SimpleNamespace(text=text, raise_for_status=lambda: None)


# --------------------------------------------------------------------------- #
#  Normalizers                                                                  #
# --------------------------------------------------------------------------- #

FEODO_CSV = (
    "# comment line\n"
    "first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n"
    "2024-01-01,192.0.2.10,447,online,2024-06-01,Dridex\n"
    "2024-01-02,198.51.100.7,443,offline,2024-06-02,Emotet\n"
)


def test_feodo_rows_become_ip_and_malware_pairs():
    assert upd._norm_feodo(FEODO_CSV) == ["192.0.2.10,Dridex", "198.51.100.7,Emotet"]


def test_feodo_skips_the_header_and_comment_rows():
    assert "first_seen_utc" not in "".join(upd._norm_feodo(FEODO_CSV))


def test_feodo_ignores_a_row_that_is_not_an_ipv4_address():
    csv = "first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n" \
          "2024-01-01,not-an-ip,447,online,2024-06-01,Dridex\n"
    assert upd._norm_feodo(csv) == []


def test_feodo_ignores_a_truncated_row():
    assert upd._norm_feodo("2024-01-01,192.0.2.10,447\n") == []


def test_tor_list_keeps_addresses_and_drops_comments():
    text = "# Tor exit list\n185.220.101.1\n\n  185.220.101.2  \n"
    assert upd._norm_tor(text) == ["185.220.101.1", "185.220.101.2"]


def test_spamhaus_drop_extracts_cidrs_from_json_lines():
    text = ('{"cidr":"192.0.2.0/24","sblid":"SBL1"}\n'
            '\n'                                           # blank line is skipped
            '{"type":"metadata","version":1}\n'
            '{"cidr":"198.51.100.0/22"}\n')
    assert upd._norm_drop(text) == ["192.0.2.0/24", "198.51.100.0/22"]


def test_spamhaus_drop_survives_a_malformed_line():
    text = '{"cidr":"192.0.2.0/24"}\nthis is not json\n{"cidr":"203.0.113.0/24"}\n'
    assert upd._norm_drop(text) == ["192.0.2.0/24", "203.0.113.0/24"]


# ── abuse.ch API feeds (now JSON, not CSV/TXT) ────────────────────────────────────
TF_JSON = json.dumps({"query_status": "ok", "data": [
    {"ioc": "1.2.3.4:8080", "ioc_type": "ip:port", "malware": "win.qakbot", "malware_printable": "QakBot"},
    {"ioc": "evil.example.com", "ioc_type": "domain", "malware_printable": "Emotet"},
]})


def test_threatfox_api_rows_become_tab_separated_triples():
    assert upd._norm_threatfox(TF_JSON) == [
        "1.2.3.4:8080\tip:port\tQakBot", "evil.example.com\tdomain\tEmotet"]


def test_threatfox_falls_back_to_the_malware_id_when_the_pretty_name_is_blank():
    body = json.dumps({"query_status": "ok", "data": [
        {"ioc": "1.2.3.4:8080", "ioc_type": "ip:port", "malware": "win.qakbot", "malware_printable": ""}]})
    assert upd._norm_threatfox(body) == ["1.2.3.4:8080\tip:port\twin.qakbot"]


def test_threatfox_ignores_unsupported_ioc_types_and_non_dict_items():
    body = json.dumps({"query_status": "ok", "data": [
        {"ioc": "deadbeef", "ioc_type": "sha256_hash", "malware_printable": "X"},
        "not-a-dict",
    ]})
    assert upd._norm_threatfox(body) == []


def test_threatfox_ignores_a_non_ok_status_and_non_json():
    assert upd._norm_threatfox(json.dumps({"query_status": "no_result", "data": []})) == []
    assert upd._norm_threatfox("410 Gone: legacy export") == []


def test_json_data_rejects_a_non_object_and_a_non_list_data():
    assert upd._json_data("[1,2,3]") == []                               # top-level not a dict
    assert upd._json_data(json.dumps({"query_status": "ok", "data": {}})) == []  # data not a list


MB_JSON = json.dumps({"query_status": "ok", "data": [
    {"sha256_hash": "A" * 64, "signature": "RedLine"},
    {"sha256_hash": "tooShort"},
    "not-a-dict",
]})


def test_malwarebazaar_api_keeps_only_full_length_sha256_lowercased():
    assert upd._norm_malwarebazaar(MB_JSON) == ["a" * 64]


def test_malwarebazaar_ignores_a_non_ok_status():
    assert upd._norm_malwarebazaar(json.dumps({"query_status": "unknown_auth_key"})) == []


def test_netapi_keeps_valid_ips_and_drops_noise():
    text = "# NetAPI recent attackers\n9.9.9.9\n\n  1.2.3.4  \nnot-an-ip\n2001:db8::1\n"
    assert upd._norm_netapi(text) == ["9.9.9.9", "1.2.3.4", "2001:db8::1"]


# --------------------------------------------------------------------------- #
#  update_feeds                                                                 #
# --------------------------------------------------------------------------- #

def _body_for(url):
    if "feodotracker" in url:
        return FEODO_CSV
    if "torproject" in url:
        return "185.220.101.1\n"
    if "spamhaus" in url:
        return '{"cidr":"192.0.2.0/24"}\n'
    if "netapi" in url:
        return "9.9.9.9\n1.2.3.4\n"
    raise AssertionError(f"unexpected GET {url}")


def _post_body_for(url):
    if "threatfox" in url:
        return TF_JSON
    if "mb-api" in url:
        return MB_JSON
    raise AssertionError(f"unexpected POST {url}")


def test_a_full_refresh_with_a_key_and_netapi_on_writes_every_feed(cache, monkeypatch):
    monkeypatch.setattr(upd, "get_auth_key", lambda: "ABUSECH-KEY")
    monkeypatch.setattr(upd, "netapi_enabled", lambda: True)
    _fake_requests(monkeypatch,
                   get_handler=lambda url, **kw: _ok(_body_for(url)),
                   post_handler=lambda url, **kw: _ok(_post_body_for(url)))

    results = upd.update_feeds()

    assert set(results) == set(upd.FEEDS)
    assert all(isinstance(v, int) and v > 0 for v in results.values()), results
    for name in upd.FEEDS:
        text = (cache / name).read_text(encoding="utf-8")
        assert text.startswith("# PacketIQ feed:")
        assert "# Refreshed:" in text and text.endswith("\n")


def test_without_a_key_the_two_abusech_feeds_are_skipped_not_errored(cache, monkeypatch):
    """No key must keep the bundled snapshot, reported as 'skipped' (not an error)."""
    _fake_requests(monkeypatch, get_handler=lambda url, **kw: _ok(_body_for(url)))
    results = upd.update_feeds()

    assert results["threatfox.tsv"].startswith("skipped: needs a free abuse.ch Auth-Key")
    assert results["malwarebazaar_sha256.txt"].startswith("skipped: needs a free abuse.ch Auth-Key")
    assert not (cache / "threatfox.tsv").exists()          # snapshot untouched
    # the free feeds still refreshed
    assert isinstance(results["feodo_c2.csv"], int)


def test_netapi_is_skipped_when_disabled_and_fetched_when_enabled(cache, monkeypatch):
    _fake_requests(monkeypatch, get_handler=lambda url, **kw: _ok(_body_for(url)))
    assert upd.update_feeds()["netapi_attackers.txt"].startswith("skipped: opt-in feed disabled")

    monkeypatch.setattr(upd, "netapi_enabled", lambda: True)
    assert upd.update_feeds()["netapi_attackers.txt"] == 2


def test_the_abusech_feeds_post_with_the_auth_key_header(cache, monkeypatch):
    monkeypatch.setattr(upd, "get_auth_key", lambda: "SECRET-KEY")
    posts = []

    def post_handler(url, **kw):
        posts.append((url, kw))
        return _ok(_post_body_for(url))

    _fake_requests(monkeypatch,
                   get_handler=lambda url, **kw: _ok(_body_for(url)),
                   post_handler=post_handler)
    upd.update_feeds()

    assert len(posts) == 2
    for _url, kw in posts:
        assert kw["headers"]["Auth-Key"] == "SECRET-KEY"
        assert kw["timeout"] == upd._TIMEOUT
    # ThreatFox goes as a JSON body, MalwareBazaar as form data
    tf = next(kw for url, kw in posts if "threatfox" in url)
    mb = next(kw for url, kw in posts if "mb-api" in url)
    assert tf["json"] == {"query": "get_iocs", "days": 1} and tf["data"] is None
    assert mb["data"] == {"query": "get_recent", "selector": "time"} and mb["json"] is None


def test_the_cache_directory_is_created_when_absent(cache, monkeypatch):
    assert not cache.exists()
    _fake_requests(monkeypatch, get_handler=lambda url, **kw: _ok(_body_for(url)))
    upd.update_feeds()
    assert cache.is_dir()


def test_a_feed_that_errors_is_reported_and_leaves_the_old_copy_intact(cache, monkeypatch):
    cache.mkdir(parents=True)
    stale = cache / "tor_exits.txt"
    stale.write_text("# previous good copy\n1.2.3.4\n", encoding="utf-8")

    tor_url = upd.FEEDS["tor_exits.txt"]["url"]

    def get_handler(url, **kw):
        if url == tor_url:
            raise ConnectionError("network unreachable")
        return _ok(_body_for(url))

    _fake_requests(monkeypatch, get_handler=get_handler)
    results = upd.update_feeds()

    assert results["tor_exits.txt"].startswith("error: ConnectionError")
    assert stale.read_text(encoding="utf-8") == "# previous good copy\n1.2.3.4\n"


def test_an_http_error_status_is_reported_per_feed(cache, monkeypatch):
    def raise_http():
        raise RuntimeError("503 Server Error")

    _fake_requests(monkeypatch,
                   get_handler=lambda url, **kw: types.SimpleNamespace(text="", raise_for_status=raise_http))
    results = upd.update_feeds()
    # the three free (GET) feeds all report the HTTP error; the auth feeds skip first
    free = ["feodo_c2.csv", "tor_exits.txt", "spamhaus_drop.txt"]
    assert all(results[f].startswith("error: RuntimeError") for f in free)


def test_a_feed_that_parses_to_nothing_is_an_error_not_an_empty_file(cache, monkeypatch):
    """Writing zero rows would silently erase working intel."""
    _fake_requests(monkeypatch, get_handler=lambda url, **kw: _ok("# only comments\n"))
    results = upd.update_feeds()
    assert results["feodo_c2.csv"] == "error: feed returned no usable rows"
    assert not (cache / "feodo_c2.csv").exists()


def test_progress_is_reported_for_every_feed(cache, monkeypatch):
    _fake_requests(monkeypatch, get_handler=lambda url, **kw: _ok(_body_for(url)))
    seen = []
    upd.update_feeds(progress=seen.append)
    assert seen == list(upd.FEEDS)


def test_free_feeds_are_fetched_with_a_timeout_and_identifying_user_agent(cache, monkeypatch):
    """No timeout means `feeds update` can hang forever on a dead endpoint."""
    calls = []

    def get_handler(url, **kw):
        calls.append(kw)
        return _ok(_body_for(url))

    _fake_requests(monkeypatch, get_handler=get_handler)
    upd.update_feeds()

    assert len(calls) == 3   # the three keyless GET feeds (auth feeds skipped w/o key)
    assert all(c["timeout"] == upd._TIMEOUT for c in calls)
    assert all("PacketIQ" in c["headers"]["User-Agent"] for c in calls)


def test_feed_definitions_are_well_formed():
    for name, feed in upd.FEEDS.items():
        assert feed["url"].startswith("https://"), f"{name} must be fetched over TLS"
        assert len(feed["header"]) == 3
        assert callable(feed["normalizer"])
        assert feed.get("method", "GET") in ("GET", "POST")
        # an authenticated feed is always POSTed to an abuse.ch API
        if feed.get("auth"):
            assert feed["method"] == "POST" and "abuse.ch" in feed["url"]
