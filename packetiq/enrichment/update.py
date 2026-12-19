"""
Feed refresher — downloads fresh OSINT feeds and writes normalized snapshots
into the user cache dir (the same filenames/format the loader reads, so a
refresh transparently overrides the bundled snapshots).

Used by:  packetiq feeds update
All downloads are best-effort; a failed feed leaves the previous copy intact.

abuse.ch migration (21 Oct 2026): ThreatFox and MalwareBazaar retired their
unauthenticated CSV/TXT exports (they now answer ``410 Gone``) in favour of the
authenticated JSON APIs. Those two feeds therefore need a free Auth-Key
(https://auth.abuse.ch/, stored via ``packetiq feeds keys set``); without one
they are skipped and the bundled snapshot is kept — never blanked.
"""

import csv
import datetime
import io
import ipaddress
import json
from typing import Any

import requests

from packetiq.enrichment.authkey import get_auth_key
from packetiq.enrichment.feeds import cache_dir, netapi_enabled

_UA = {"User-Agent": "PacketIQ/1.0 (+threat-intel refresh)"}
_TIMEOUT = 30


def _stamp_header(name: str, source: str, fmt: str) -> str:
    ts = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC")
    return (
        f"# PacketIQ feed: {name}\n"
        f"# Source : {source}\n"
        f"# Format : {fmt}\n"
        f"# Refreshed: {ts}\n"
        f"# Lines starting with '#' are ignored.\n"
    )


# ── Normalizers: raw feed response (text) -> list[str] of snapshot lines ──────────
def _norm_feodo(text: str) -> list[str]:
    rows = []
    for r in csv.reader(io.StringIO(text)):
        if not r or r[0].startswith("#") or r[0] == "first_seen_utc":
            continue
        if len(r) >= 6 and r[1].count(".") == 3:
            rows.append(f"{r[1]},{r[5]}")
    return rows


def _norm_tor(text: str) -> list[str]:
    return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]


def _norm_drop(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
            if o.get("cidr"):
                out.append(o["cidr"])
        except Exception:  # nosec B112 # skip a malformed feed line, keep parsing the rest
            continue
    return out


def _json_data(text: str) -> list:
    """Parse an abuse.ch API reply and return its ``data`` list, or [] on any
    non-OK status / malformed body (the refresher then reports 'no usable rows'
    rather than blanking the snapshot)."""
    try:
        payload = json.loads(text)
    except ValueError:
        return []
    if not isinstance(payload, dict) or payload.get("query_status") != "ok":
        return []
    data = payload.get("data")
    return data if isinstance(data, list) else []


def _norm_threatfox(text: str) -> list[str]:
    """ThreatFox API (get_iocs) JSON -> ``ioc<TAB>type<TAB>malware`` lines, keeping
    only the IOC types the loader understands (ip:port / domain / url)."""
    out = []
    for item in _json_data(text):
        if not isinstance(item, dict):
            continue
        ioc = str(item.get("ioc") or "").strip()
        itype = str(item.get("ioc_type") or "").strip()
        malware = str(item.get("malware_printable") or item.get("malware") or "").strip() or "malware"
        if ioc and itype in ("ip:port", "domain", "url"):
            out.append(f"{ioc}\t{itype}\t{malware}")
    return out


def _norm_malwarebazaar(text: str) -> list[str]:
    """MalwareBazaar API (get_recent) JSON -> one SHA-256 per line."""
    out = []
    for item in _json_data(text):
        if not isinstance(item, dict):
            continue
        h = str(item.get("sha256_hash") or "").strip().lower()
        if len(h) == 64:
            out.append(h)
    return out


def _norm_netapi(text: str) -> list[str]:
    """NetAPI recent-attacker list -> one validated IPv4/IPv6 address per line."""
    out = []
    for raw in text.splitlines():
        ip = raw.strip()
        if not ip or ip.startswith("#"):
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        out.append(ip)
    return out


# Each feed: filename -> dict(url, header, normalizer[, method, json, form, auth, optin]).
#   auth  — attach the abuse.ch Auth-Key header (feed skipped when no key is set)
#   optin — only fetched when the opt-in feed is enabled (off by default)
FEEDS: dict[str, dict[str, Any]] = {
    "feodo_c2.csv": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "header": ("Feodo Tracker C2 IPs", "abuse.ch Feodo Tracker", "ip,malware"),
        "normalizer": _norm_feodo,
    },
    "threatfox.tsv": {
        "url": "https://threatfox-api.abuse.ch/api/v1/",
        "header": ("ThreatFox IOCs (recent)", "abuse.ch ThreatFox API", "ioc<TAB>type<TAB>malware"),
        "normalizer": _norm_threatfox,
        "method": "POST",
        "json": {"query": "get_iocs", "days": 1},
        "auth": True,
    },
    "tor_exits.txt": {
        "url": "https://check.torproject.org/torbulkexitlist",
        "header": ("Tor exit nodes", "Tor Project", "one IP per line"),
        "normalizer": _norm_tor,
    },
    "spamhaus_drop.txt": {
        "url": "https://www.spamhaus.org/drop/drop_v4.json",
        "header": ("Spamhaus DROP", "Spamhaus", "one CIDR per line"),
        "normalizer": _norm_drop,
    },
    "malwarebazaar_sha256.txt": {
        "url": "https://mb-api.abuse.ch/api/v1/",
        "header": ("MalwareBazaar recent SHA-256", "abuse.ch MalwareBazaar API", "one sha256 per line"),
        "normalizer": _norm_malwarebazaar,
        "method": "POST",
        "form": {"query": "get_recent", "selector": "time"},
        "auth": True,
    },
    "netapi_attackers.txt": {
        "url": "https://netapi.com/api2/netapi-compromised-ips.txt",
        "header": ("NetAPI recent attacker IPs", "NetAPI (netapi.com) — unverified", "one IP per line"),
        "normalizer": _norm_netapi,
        "optin": True,
    },
}

_NEEDS_KEY = ("skipped: needs a free abuse.ch Auth-Key — get one at "
              "https://auth.abuse.ch/ then run 'packetiq feeds keys set'")
_OPTIN_OFF = ("skipped: opt-in feed disabled — enable with PACKETIQ_ENABLE_NETAPI=1 "
              "or [enrichment] netapi_enabled=true")


def update_feeds(progress=None) -> dict:
    """
    Download and normalize all feeds into the cache dir.
    Returns {filename: count_or_status_string}. A plain ``int`` is a success
    (row count); a string starting with ``skipped:`` means the feed was not
    fetched (no key / opt-in off), and any other string is an ``error:``.
    `progress` is an optional callable(name:str) for UI updates.
    """
    out_dir = cache_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {}

    for filename, feed in FEEDS.items():
        if progress:
            progress(filename)

        if feed.get("optin") and not netapi_enabled():
            results[filename] = _OPTIN_OFF
            continue

        headers = dict(_UA)
        if feed.get("auth"):
            key = get_auth_key()
            if not key:
                results[filename] = _NEEDS_KEY
                continue
            headers["Auth-Key"] = key

        try:
            if feed.get("method") == "POST":
                resp = requests.post(feed["url"], headers=headers, json=feed.get("json"),
                                     data=feed.get("form"), timeout=_TIMEOUT)
            else:
                resp = requests.get(feed["url"], headers=headers, timeout=_TIMEOUT)
            resp.raise_for_status()
            rows = feed["normalizer"](resp.text)
            if not rows:
                results[filename] = "error: feed returned no usable rows"
                continue
            body = _stamp_header(*feed["header"]) + "\n".join(rows) + "\n"
            (out_dir / filename).write_text(body, encoding="utf-8")
            results[filename] = len(rows)
        except Exception as exc:  # noqa: BLE001 — best-effort, report per feed
            results[filename] = f"error: {type(exc).__name__}: {exc}"

    return results
