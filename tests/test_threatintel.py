"""Threat-intel aggregator (PacketIQ 3.0, Phase 4).

Every live path runs against an injected fake HTTP client and a mocked keyring, so no
test touches the network or the real OS keyring — the conftest ``no_network`` guard is
only ever a backstop here. The one source exercised end-to-end for real is the offline
bundled-feed provider.
"""

from __future__ import annotations

from types import SimpleNamespace

import keyring
import keyring.errors
import pytest

from packetiq.threatintel import aggregator, keyvault
from packetiq.threatintel.cache import IntelCache, default_path
from packetiq.threatintel.http import HttpClient, HttpResponse
from packetiq.threatintel.models import (
    CLEAN,
    DOMAIN,
    ERROR,
    HASH,
    IP,
    NO_KEY,
    NOT_FOUND,
    OK,
    RATE_LIMITED,
    Indicator,
    ProviderVerdict,
)
from packetiq.threatintel.providers.base import Provider
from packetiq.threatintel.providers.local import LocalFeedProvider
from packetiq.threatintel.providers.otx import OTXProvider
from packetiq.threatintel.providers.virustotal import VirusTotalProvider
from packetiq.threatintel.ratelimit import RateLimiter


# ── fakes ─────────────────────────────────────────────────────────────────────
class _Http:
    """A stand-in HttpClient that returns one canned response and records the call."""

    def __init__(self, response):
        self._response = response
        self.last = None

    def request(self, method, url, *, headers=None, params=None, data=None, timeout=15):
        self.last = (method, url, headers)
        return self._response


class FakeProvider(Provider):
    name = "fake"
    label = "Fake"
    supports = frozenset({IP})
    requires_key = False
    per_minute = 0

    def __init__(self, verdict=None, raises=False):
        self._verdict = verdict
        self._raises = raises
        self.calls = 0

    def lookup(self, indicator, http, api_key):
        self.calls += 1
        if self._raises:
            raise RuntimeError("boom")
        return self._verdict or ProviderVerdict(
            self.name, indicator.value, indicator.kind, OK, malicious=True)


def _result(**kw):
    return SimpleNamespace(
        file_transfers=kw.get("file_transfers", {}),
        external_ips=kw.get("external_ips", set()),
        dns_resolutions=kw.get("dns_resolutions", {}))


# ── http ────────────────────────────────────────────────────────────────────
class _FakeRequestsResp:
    def __init__(self, status, payload, text="", raise_json=False):
        self.status_code = status
        self._payload = payload
        self.text = text
        self._raise = raise_json

    def json(self):
        if self._raise:
            raise ValueError("no json")
        return self._payload


def test_http_client_merges_headers_and_parses_json(monkeypatch):
    captured = {}

    def fake_request(method, url, headers=None, params=None, data=None, timeout=None):
        captured.update(method=method, url=url, headers=headers)
        return _FakeRequestsResp(200, {"ok": True})

    monkeypatch.setattr("requests.request", fake_request)
    resp = HttpClient().request("GET", "http://x", headers={"a": "b"})
    assert resp.status_code == 200 and resp.json == {"ok": True} and resp.ok
    assert captured["headers"]["a"] == "b" and "User-Agent" in captured["headers"]


def test_http_client_tolerates_non_json_body(monkeypatch):
    monkeypatch.setattr("requests.request",
                        lambda *a, **k: _FakeRequestsResp(500, None, "oops", raise_json=True))
    resp = HttpClient().request("GET", "http://x")
    assert resp.json is None and resp.text == "oops" and not resp.ok


# ── keyvault ──────────────────────────────────────────────────────────────────
def _clear_vt_env(monkeypatch):
    for name in ("PACKETIQ_VT_API_KEY", "VIRUSTOTAL_API_KEY", "VT_API_KEY"):
        monkeypatch.delenv(name, raising=False)


def test_key_from_environment(monkeypatch):
    monkeypatch.setenv("PACKETIQ_VT_API_KEY", "  envkey  ")
    assert keyvault.get_key("virustotal") == "envkey"


def test_key_falls_back_to_keyring(monkeypatch):
    _clear_vt_env(monkeypatch)
    monkeypatch.setattr("keyring.get_password", lambda service, user: "ringkey")
    assert keyvault.get_key("virustotal") == "ringkey"


def test_keyring_error_is_swallowed(monkeypatch):
    def boom(service, user):
        raise keyring.errors.KeyringError("no backend")

    monkeypatch.setattr("keyring.get_password", boom)
    assert keyvault._from_keyring("virustotal") is None


def test_key_from_dotenv(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text('# comment\nNOPE\nVT_API_KEY = "filekey"\n')
    _clear_vt_env(monkeypatch)
    monkeypatch.setattr("keyring.get_password", lambda service, user: None)
    assert keyvault.get_key("virustotal") == "filekey"


def test_dotenv_unknown_provider_and_missing_file(tmp_path, monkeypatch):
    assert keyvault._from_dotenv("nobody") is None            # provider not in the map
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    assert keyvault._from_dotenv("virustotal") is None        # no .env / ../.env present


def test_set_list_and_delete_keys(monkeypatch):
    stored = {}
    monkeypatch.setattr("keyring.set_password",
                        lambda service, user, pw: stored.update(v=(service, user, pw)))
    keyvault.set_key("otx", "SECRET")
    assert stored["v"][1] == "otx" and stored["v"][2] == "SECRET"

    monkeypatch.setattr("keyring.delete_password", lambda service, user: None)
    assert keyvault.delete_key("otx") is True

    def no_entry(service, user):
        raise keyring.errors.PasswordDeleteError()

    monkeypatch.setattr("keyring.delete_password", no_entry)
    assert keyvault.delete_key("otx") is False


def test_configured_and_known_providers(monkeypatch):
    monkeypatch.setenv("PACKETIQ_OTX_API_KEY", "k")
    assert keyvault.configured("otx") is True
    assert "virustotal" in keyvault.known_providers() and "otx" in keyvault.known_providers()


# ── cache ─────────────────────────────────────────────────────────────────────
def test_default_path_prefers_env_then_home(monkeypatch):
    monkeypatch.setenv("PACKETIQ_TI_CACHE", "/tmp/x/y.db")
    assert default_path() == "/tmp/x/y.db"
    monkeypatch.delenv("PACKETIQ_TI_CACHE", raising=False)
    assert default_path().endswith("ti_cache.db")


def test_cache_roundtrip_in_memory():
    cache = IntelCache(":memory:")
    assert cache.get("p", "ip", "1.1.1.1") is None
    cache.put("p", "ip", "1.1.1.1", {"x": 1})
    assert cache.get("p", "ip", "1.1.1.1") == {"x": 1}
    cache.close()


def test_cache_creates_its_parent_directory(tmp_path):
    cache = IntelCache(str(tmp_path / "sub" / "c.db"))
    cache.put("p", "ip", "a", {"y": 2})
    assert cache.get("p", "ip", "a") == {"y": 2}
    cache.close()


def test_cache_entries_expire():
    clock = [1000.0]
    cache = IntelCache(":memory:", ttl=10, now=lambda: clock[0])
    cache.put("p", "ip", "a", {"z": 3})
    clock[0] = 1005.0
    assert cache.get("p", "ip", "a") == {"z": 3}      # still fresh
    clock[0] = 1020.0
    assert cache.get("p", "ip", "a") is None          # past the TTL
    cache.close()


def test_cache_disabled_when_the_path_is_unwritable(tmp_path):
    """A read-only HOME / container rootfs must degrade to no-cache, never crash the
    lookup — the cache only saves re-spending a quota, it is not the source of truth."""
    blocker = tmp_path / "afile"
    blocker.write_text("x")                               # a file where a dir is needed
    cache = IntelCache(str(blocker / "sub" / "c.db"))     # mkdir(parents=True) -> OSError
    assert cache._conn is None                            # cache disabled, not raised
    assert cache.get("p", "ip", "a") is None              # disabled read
    cache.put("p", "ip", "a", {"n": 1})                   # disabled write, no-op
    assert cache.get("p", "ip", "a") is None
    cache.close()                                         # safe on a disabled cache


def test_cache_write_failure_is_swallowed():
    """If the DB turns read-only mid-session, put degrades instead of aborting analysis."""
    cache = IntelCache(":memory:")
    cache._conn.execute("PRAGMA query_only = ON")         # make any write fail
    cache.put("p", "ip", "a", {"n": 1})                   # must not raise
    cache.close()


# ── ratelimit ───────────────────────────────────────────────────────────────
def test_ratelimiter_unlimited_never_sleeps():
    slept = []
    RateLimiter(0, sleep=slept.append).acquire()
    assert slept == []


def test_ratelimiter_spaces_calls():
    clock = [0.0]
    slept = []
    limiter = RateLimiter(60, now=lambda: clock[0], sleep=slept.append)   # 1s interval
    limiter.acquire()                 # first call: nothing to wait for
    clock[0] = 0.3
    limiter.acquire()                 # 0.7s still owed -> sleeps
    clock[0] = 5.0
    limiter.acquire()                 # plenty of time passed -> no sleep
    assert slept == [pytest.approx(0.7)]


# ── providers: base + local ────────────────────────────────────────────────
def test_base_provider_lookup_is_abstract():
    with pytest.raises(NotImplementedError):
        Provider().lookup(Indicator("x", IP), None, None)


def _store():
    from packetiq.detection.models import Severity
    from packetiq.enrichment.feeds import IOCHit, IOCStore
    store = IOCStore()
    store.bad_hashes["d" * 64] = IOCHit("d" * 64, "hash", "MalwareBazaar", "Trojan", Severity.CRITICAL)
    store.bad_ips["9.9.9.9"] = IOCHit("9.9.9.9", "ip", "Feodo", "C2", Severity.HIGH)
    store.bad_domains["evil.test"] = IOCHit("evil.test", "domain", "ThreatFox", "C2 domain", Severity.HIGH)
    return store


def test_local_provider_hits_each_kind_and_a_miss():
    provider = LocalFeedProvider(store=_store())
    assert provider.lookup(Indicator("d" * 64, HASH), None, None).malicious is True
    assert provider.lookup(Indicator("9.9.9.9", IP), None, None).malicious is True
    dom = provider.lookup(Indicator("evil.test", DOMAIN), None, None)
    assert dom.malicious is True and dom.label == "C2 domain"
    miss = provider.lookup(Indicator("1.1.1.1", IP), None, None)
    assert miss.malicious is False and miss.status == NOT_FOUND


# ── providers: VirusTotal ─────────────────────────────────────────────────────
def _vt(status, stats=None):
    body = {"data": {"attributes": {"last_analysis_stats": stats}}} if stats is not None else {}
    return HttpResponse(status, body)


def test_vt_without_a_key():
    assert VirusTotalProvider().lookup(Indicator("x", HASH), _Http(None), None).status == NO_KEY


def test_vt_status_codes():
    vt = VirusTotalProvider()
    assert vt.lookup(Indicator("x", IP), _Http(_vt(404)), "K").status == NOT_FOUND
    assert vt.lookup(Indicator("x", DOMAIN), _Http(_vt(429)), "K").status == RATE_LIMITED
    assert vt.lookup(Indicator("x", HASH), _Http(HttpResponse(500, None)), "K").status == ERROR
    assert vt.lookup(Indicator("x", HASH), _Http(HttpResponse(200, ["nd"])), "K").status == ERROR


def test_vt_flagged_clean_and_empty_stats():
    vt = VirusTotalProvider()
    flagged = vt.lookup(Indicator("h", HASH),
                        _Http(_vt(200, {"malicious": 12, "suspicious": 1, "harmless": 50,
                                        "undetected": 7, "timeout": 0})), "K")
    assert flagged.status == OK and flagged.malicious is True and flagged.score == 13
    assert flagged.detections == "13/70 engines" and "gui/file/h" in flagged.link

    clean = vt.lookup(Indicator("h", HASH), _Http(_vt(200, {"malicious": 0, "harmless": 5})), "K")
    assert clean.status == CLEAN and clean.malicious is False and clean.detections == "0/5 engines"

    empty = vt.lookup(Indicator("h", HASH), _Http(_vt(200, {})), "K")
    assert empty.status == CLEAN and empty.detections == ""


# ── providers: OTX ────────────────────────────────────────────────────────────
def _otx(status, info=None):
    return HttpResponse(status, {"pulse_info": info} if info is not None else {})


def test_otx_without_a_key():
    assert OTXProvider().lookup(Indicator("x", HASH), _Http(None), None).status == NO_KEY


def test_otx_status_codes():
    otx = OTXProvider()
    assert otx.lookup(Indicator("x", IP), _Http(_otx(404)), "K").status == NOT_FOUND
    assert otx.lookup(Indicator("x", DOMAIN), _Http(_otx(429)), "K").status == RATE_LIMITED
    assert otx.lookup(Indicator("x", HASH), _Http(HttpResponse(500, None)), "K").status == ERROR
    assert otx.lookup(Indicator("x", HASH), _Http(HttpResponse(200, ["nd"])), "K").status == ERROR


def test_otx_flagged_and_clean():
    otx = OTXProvider()
    flagged = otx.lookup(Indicator("h", HASH), _Http(_otx(200, {
        "count": 3,
        "pulses": [{"name": "Emotet"}, {"name": "Qbot"}, "notadict", {"name": "z"}]})), "K")
    assert flagged.status == OK and flagged.malicious is True and flagged.score == 3
    assert "3 OTX pulse" in flagged.detections and flagged.label == "Emotet; Qbot"

    clean = otx.lookup(Indicator("1.2.3.4", IP), _Http(_otx(200, {"count": 0, "pulses": []})), "K")
    assert clean.status == CLEAN and clean.malicious is False


# ── aggregator ────────────────────────────────────────────────────────────────
def test_extract_indicators_from_object_and_dict():
    obj = _result(
        file_transfers={"files": [{"sha256": "AB"}, {"sha256": "ab"}, {"sha256": ""}]},
        external_ips={"2.2.2.2"},
        dns_resolutions={"2.2.2.2": ["E.com", "e.com"]})
    kinds = [(i.kind, i.value) for i in aggregator.extract_indicators(obj)]
    assert ("hash", "ab") in kinds and ("ip", "2.2.2.2") in kinds and ("domain", "e.com") in kinds
    assert len([k for k in kinds if k[0] == "hash"]) == 1        # AB/ab/"" -> one hash

    as_dict = {"file_transfers": {"files": [{"sha256": "ff"}]},
               "external_ips": ["3.3.3.3"], "dns_resolutions": {}}
    assert any(i.kind == "hash" and i.value == "ff"
               for i in aggregator.extract_indicators(as_dict))


def test_aggregate_skips_providers_without_a_key(monkeypatch):
    monkeypatch.setattr(aggregator.keyvault, "get_key", lambda name: None)
    ti = aggregator.aggregate(_result(external_ips={"5.5.5.5"}),
                              cache=IntelCache(":memory:"), sleep=lambda s: None)
    assert "local-feeds" in ti.providers_used
    assert "virustotal" in ti.providers_skipped and "otx" in ti.providers_skipped


def test_aggregate_consensus_and_payload():
    fake = FakeProvider(ProviderVerdict("fake", "5.5.5.5", "ip", OK,
                                        malicious=True, detections="1/1"))
    ti = aggregator.aggregate(_result(external_ips={"5.5.5.5"}),
                              providers=[fake], cache=IntelCache(":memory:"),
                              sleep=lambda s: None)
    assert fake.calls == 1
    assert ti.indicators[0].malicious is True and ti.indicators[0].flagged_by == 1
    assert ti.stats["flagged"] == 1 and ti.stats["queried"] == 1
    payload = aggregator.to_payload(ti)
    assert payload["providers_used"] == ["fake"]
    assert payload["indicators"][0]["sources"][0]["detections"] == "1/1"


def test_aggregate_serves_from_cache():
    cache = IntelCache(":memory:")
    cache.put("fake", "ip", "5.5.5.5", {
        "provider": "fake", "indicator": "5.5.5.5", "kind": "ip", "status": "ok",
        "malicious": True, "score": None, "detections": "cached", "label": "",
        "link": "", "detail": ""})
    fake = FakeProvider()
    ti = aggregator.aggregate(_result(external_ips={"5.5.5.5"}),
                              providers=[fake], cache=cache, sleep=lambda s: None)
    assert fake.calls == 0 and ti.stats["cache_hits"] == 1
    assert ti.indicators[0].sources[0].detections == "cached"


def test_aggregate_skips_unsupported_kind():
    fake = FakeProvider()                                   # supports IP only
    ti = aggregator.aggregate(_result(file_transfers={"files": [{"sha256": "deadbeef"}]}),
                              providers=[fake], cache=IntelCache(":memory:"))
    assert fake.calls == 0
    assert ti.indicators[0].malicious is False and ti.indicators[0].flagged_by == 0


def test_aggregate_isolates_a_crashing_provider():
    fake = FakeProvider(raises=True)
    ti = aggregator.aggregate(_result(external_ips={"5.5.5.5"}),
                              providers=[fake], cache=IntelCache(":memory:"))
    verdict = ti.indicators[0].sources[0]
    assert verdict.status == ERROR and "RuntimeError" in verdict.detail
    assert ti.indicators[0].malicious is False


def test_aggregate_with_all_defaults(monkeypatch, tmp_path):
    monkeypatch.setenv("PACKETIQ_TI_CACHE", str(tmp_path / "c.db"))
    monkeypatch.setattr(aggregator.keyvault, "get_key", lambda name: None)
    ti = aggregator.aggregate(_result(external_ips={"6.6.6.6"}))
    assert ti.providers_used == ["local-feeds"]        # offline, default providers/http/cache
