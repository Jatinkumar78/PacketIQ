"""The opt-in NetAPI attacker-IP feed (``enrichment/feeds.py``).

NetAPI is an unverified, high-volume third-party list, so it ships **off** and,
when enabled, is loaded last at MEDIUM severity so it can never downgrade or
override a curated abuse.ch / Spamhaus hit. These pin that contract.
"""

from __future__ import annotations

import pytest

from packetiq import config
from packetiq.detection.models import Severity
from packetiq.enrichment import feeds


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.delenv("PACKETIQ_ENABLE_NETAPI", raising=False)
    feeds.load_store.cache_clear()
    config.reload()
    yield
    feeds.load_store.cache_clear()
    config.reload()


@pytest.fixture
def feed_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PACKETIQ_FEED_DIR", str(tmp_path))
    return tmp_path


# ── the enablement gate ─────────────────────────────────────────────────────────────
@pytest.mark.parametrize("val", ["1", "true", "YES", "on"])
def test_enabled_via_env(monkeypatch, val):
    monkeypatch.setenv("PACKETIQ_ENABLE_NETAPI", val)
    assert feeds.netapi_enabled() is True


def test_enabled_via_config(monkeypatch):
    monkeypatch.setattr("packetiq.config.get", lambda section, key, default=None: True)
    assert feeds.netapi_enabled() is True


def test_disabled_by_default():
    assert feeds.netapi_enabled() is False


# ── loading ─────────────────────────────────────────────────────────────────────────
def test_netapi_ips_load_as_medium_when_enabled(feed_dir, monkeypatch):
    (feed_dir / "netapi_attackers.txt").write_text("9.9.9.9\n1.2.3.4\n", encoding="utf-8")
    monkeypatch.setenv("PACKETIQ_ENABLE_NETAPI", "1")
    feeds.load_store.cache_clear()

    store = feeds.load_store()
    hit = store.lookup_ip("9.9.9.9")
    assert hit is not None
    assert hit.source == "NetAPI" and hit.severity is Severity.MEDIUM
    assert "unverified" in hit.label.lower()
    assert store.counts["NetAPI (recent attackers)"] == 2


def test_netapi_ips_absent_when_disabled(feed_dir):
    (feed_dir / "netapi_attackers.txt").write_text("9.9.9.9\n", encoding="utf-8")
    feeds.load_store.cache_clear()

    store = feeds.load_store()
    assert store.lookup_ip("9.9.9.9") is None
    assert "NetAPI (recent attackers)" not in store.counts


def test_netapi_never_downgrades_a_curated_hit(feed_dir, monkeypatch):
    # the same IP appears in the curated Feodo feed (CRITICAL) and in NetAPI (MEDIUM)
    (feed_dir / "feodo_c2.csv").write_text("1.2.3.4,Dridex\n", encoding="utf-8")
    (feed_dir / "netapi_attackers.txt").write_text("1.2.3.4\n9.9.9.9\n", encoding="utf-8")
    monkeypatch.setenv("PACKETIQ_ENABLE_NETAPI", "1")
    feeds.load_store.cache_clear()

    store = feeds.load_store()
    assert store.lookup_ip("1.2.3.4").severity is Severity.CRITICAL   # curated wins
    assert store.lookup_ip("9.9.9.9").severity is Severity.MEDIUM     # NetAPI-only


# ── provenance panel ────────────────────────────────────────────────────────────────
def test_feed_details_lists_netapi_only_when_enabled(feed_dir, monkeypatch):
    (feed_dir / "netapi_attackers.txt").write_text("9.9.9.9\n", encoding="utf-8")

    feeds.load_store.cache_clear()
    assert not any(f["name"] == "NetAPI (opt-in)" for f in feeds.feed_details())

    monkeypatch.setenv("PACKETIQ_ENABLE_NETAPI", "1")
    feeds.load_store.cache_clear()
    netapi = [f for f in feeds.feed_details() if f["name"] == "NetAPI (opt-in)"]
    assert len(netapi) == 1 and netapi[0]["severity"] == "MEDIUM"
