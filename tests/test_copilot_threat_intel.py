"""The threat-intel rendering (`packetiq.copilot.threat_intel`) and its CLI surfaces:
the visible panel, the opt-in `--threat-intel` apply step, and the `ti-keys` command
group. The formatter is pure (aggregator payload in, text out), so these feed the
payload directly; the aggregation itself is covered by `test_threatintel.py`.
"""

from __future__ import annotations

from types import SimpleNamespace

import keyring.errors
from click.testing import CliRunner

from packetiq import cli
from packetiq.cli import main
from packetiq.copilot.threat_intel import (
    _provider_label,
    threat_intel_lines,
    threat_intel_section,
)


def _payload():
    return {
        "indicators": [
            {"indicator": "deadbeef", "kind": "hash", "malicious": True, "flagged_by": 2,
             "sources": [
                 {"provider": "virustotal", "malicious": True, "detections": "12/70 engines",
                  "label": "", "status": "ok"},
                 {"provider": "local-feeds", "malicious": True, "detections": "MalwareBazaar",
                  "label": "Trojan", "status": "ok"},
                 {"provider": "otx", "malicious": False, "detections": "", "label": "",
                  "status": "clean"},
             ]},
            {"indicator": "8.8.8.8", "kind": "ip", "malicious": False, "flagged_by": 0,
             "sources": []},
        ],
        "providers_used": ["local-feeds", "virustotal", "otx"],
        "providers_skipped": {"otx": "no API key configured"},
        "stats": {"indicators": 2, "flagged": 1},
    }


# ── formatter ─────────────────────────────────────────────────────────────────
def test_formatter_is_blank_when_nothing_checked():
    assert threat_intel_lines({}) == []
    assert threat_intel_lines(None) == []
    assert threat_intel_section({}) == ""


def test_formatter_summary_flagged_sources_and_skipped():
    lines = threat_intel_lines(_payload())
    assert lines[0] == ("Checked 2 capture indicator(s) against bundled feeds, "
                        "VirusTotal, OTX; 1 flagged.")
    flagged = next(line for line in lines if line.startswith("hash deadbeef"))
    assert "flagged by 2" in flagged
    assert "VirusTotal (12/70 engines)" in flagged
    assert "bundled feeds (MalwareBazaar)" in flagged
    assert "OTX" not in flagged                                   # the clean OTX source is dropped
    assert not any(line.startswith("ip 8.8.8.8") for line in lines)   # clean indicator omitted
    assert any(line == "Not queried: OTX (no API key configured)" for line in lines)


def test_formatter_section_wraps_and_notes_vt_terms():
    section = threat_intel_section(_payload())
    assert section.startswith("=== THREAT INTELLIGENCE")
    assert "non-commercial" in section
    assert "hash deadbeef" in section


def test_formatter_reports_skipped_only_run():
    lines = threat_intel_lines({
        "indicators": [], "providers_used": [],
        "providers_skipped": {"virustotal": "no API key configured"},
        "stats": {"indicators": 0, "flagged": 0}})
    assert lines[0].startswith("Checked 0 capture indicator(s) against no providers")
    assert any("Not queried: VirusTotal" in line for line in lines)


def test_provider_label_known_and_unknown():
    assert _provider_label("virustotal") == "VirusTotal"
    assert _provider_label("mystery") == "mystery"


# ── CLI: apply + panel ──────────────────────────────────────────────────────
def test_apply_threat_intel_is_a_noop_without_the_flag():
    result = SimpleNamespace(threat_intel={})
    cli._apply_threat_intel(result, False)
    assert result.threat_intel == {}


def test_apply_threat_intel_runs_offline_when_opted_in(monkeypatch, tmp_path):
    monkeypatch.setenv("PACKETIQ_TI_CACHE", str(tmp_path / "c.db"))
    from packetiq.threatintel import aggregator
    monkeypatch.setattr(aggregator.keyvault, "get_key", lambda name: None)
    result = SimpleNamespace(threat_intel={}, file_transfers={},
                             external_ips={"7.7.7.7"}, dns_resolutions={})
    cli._apply_threat_intel(result, True)
    assert result.threat_intel["providers_used"] == ["local-feeds"]


def test_print_threat_intel_empty_and_populated():
    with cli.ui.console.capture() as cap:
        cli._print_threat_intel({})
    assert cap.get() == ""

    with cli.ui.console.capture() as cap:
        cli._print_threat_intel(_payload())
    out = cap.get()
    assert "THREAT INTELLIGENCE" in out and "flagged by 2" in out


# ── CLI: ti-keys ──────────────────────────────────────────────────────────────
def test_ti_keys_list(monkeypatch):
    from packetiq.threatintel import keyvault
    monkeypatch.setattr(keyvault, "configured", lambda provider: provider == "virustotal")
    result = CliRunner().invoke(main, ["ti-keys", "list"])
    assert result.exit_code == 0
    assert "virustotal: configured" in result.output
    assert "otx: not set" in result.output


def test_ti_keys_set_stores_without_echoing(monkeypatch):
    stored = {}
    from packetiq.threatintel import keyvault
    monkeypatch.setattr(keyvault, "set_key", lambda provider, key: stored.update(p=provider, k=key))
    result = CliRunner().invoke(main, ["ti-keys", "set", "virustotal"], input="SUPERSECRET\n")
    assert result.exit_code == 0
    assert stored == {"p": "virustotal", "k": "SUPERSECRET"}
    assert "SUPERSECRET" not in result.output          # the key is never printed back


def test_ti_keys_set_rejects_unknown_provider():
    result = CliRunner().invoke(main, ["ti-keys", "set", "bogus"], input="x\n")
    assert "Unknown provider" in result.output


def test_ti_keys_set_reports_a_keyring_failure(monkeypatch):
    from packetiq.threatintel import keyvault

    def boom(provider, key):
        raise keyring.errors.KeyringError("no backend")

    monkeypatch.setattr(keyvault, "set_key", boom)
    result = CliRunner().invoke(main, ["ti-keys", "set", "otx"], input="k\n")
    assert "Could not store" in result.output


def test_ti_keys_remove(monkeypatch):
    from packetiq.threatintel import keyvault
    monkeypatch.setattr(keyvault, "delete_key", lambda provider: True)
    assert "Removed" in CliRunner().invoke(main, ["ti-keys", "remove", "otx"]).output
    monkeypatch.setattr(keyvault, "delete_key", lambda provider: False)
    assert "No otx API key" in CliRunner().invoke(main, ["ti-keys", "remove", "otx"]).output


# ── CLI copilot context section ──────────────────────────────────────────────
def test_context_builder_threat_intel_section():
    from packetiq.copilot.context_builder import _threat_intel
    assert "THREAT INTELLIGENCE" in _threat_intel(SimpleNamespace(threat_intel=_payload()))
    assert _threat_intel(SimpleNamespace(threat_intel={})) == ""
