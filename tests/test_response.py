"""Advisory response plan (PacketIQ 3.0, Phase 7).

The planner is pure — it turns a finished analysis into a list of out-of-band
recommendations and enforces nothing — so these drive it with crafted events and
result summaries and assert the plan it synthesises. The formatter tests pin the
shared rendering used by the CLI panel and both copilot contexts.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from packetiq.copilot.response import response_lines, response_section
from packetiq.detection.models import DetectionEvent, EventType, Severity
from packetiq.response import build_plan, rules, to_payload
from packetiq.response import planner as planner_mod
from packetiq.response.models import (
    ActionKind,
    ResponseAction,
    ResponseLevel,
    ResponsePlan,
)


def _ev(etype, sev, src, dst="", evidence=None):
    return DetectionEvent(etype, sev, src, "desc", dst_ip=dst, evidence=evidence or {})


def _result(**kw):
    kw.setdefault("external_ips", set())
    return SimpleNamespace(**kw)


# ── rules ────────────────────────────────────────────────────────────────────────
def test_block_rules_are_the_inverse_of_each_other():
    block = rules.block_ip("1.2.3.4")
    assert block["nftables"] == ["nft add rule inet filter input ip saddr 1.2.3.4 drop"]
    assert "iptables -A INPUT -s 1.2.3.4 -j DROP" in block["iptables"]
    assert "1.2.3.4" in block["windows"][0]
    undo = rules.unblock_ip("1.2.3.4")
    assert "delete" in undo["nftables"][0] and "-D INPUT" in undo["iptables"][0]


# ── models ───────────────────────────────────────────────────────────────────────
def test_to_payload_counts_by_level_and_kind():
    plan = ResponsePlan(actions=[
        ResponseAction(ActionKind.BLOCK_IP, ResponseLevel.L1_AUTOMATIC, "1.1.1.1", "CRITICAL"),
        ResponseAction(ActionKind.BLOCK_IP, ResponseLevel.L2_SUPERVISED, "2.2.2.2", "HIGH"),
        ResponseAction(ActionKind.ISOLATE_HOST, ResponseLevel.L3_APPROVAL, "10.0.0.1", "HIGH"),
    ], generated_at="now", truncated=True)
    payload = to_payload(plan)
    assert payload["stats"] == {"total": 3, "by_level": {"L1": 1, "L2": 1, "L3": 1},
                                "by_kind": {"block_ip": 2, "isolate_host": 1}}
    assert payload["truncated"] is True
    assert payload["actions"][0]["level_label"] == "automatic (confirmed)"
    assert {a["level_label"] for a in payload["actions"]} == {
        "automatic (confirmed)", "supervised (review)", "human approval"}


def test_to_payload_of_an_empty_plan():
    payload = to_payload(ResponsePlan())
    assert payload["stats"] == {"total": 0, "by_level": {}, "by_kind": {}}
    assert payload["actions"] == [] and payload["notice"]


# ── planner ──────────────────────────────────────────────────────────────────────
def test_build_plan_over_a_rich_capture():
    events = [
        _ev(EventType.BRUTE_FORCE, Severity.HIGH, "45.33.32.156", "192.168.1.50"),
        _ev(EventType.PORT_SCAN, Severity.MEDIUM, "45.33.32.156", "192.168.1.50"),
        _ev(EventType.C2_BEACON, Severity.CRITICAL, "192.168.1.50", "185.199.108.153"),
        _ev(EventType.REVERSE_SHELL, Severity.CRITICAL, "192.168.1.50", "45.33.32.156"),
        _ev(EventType.CREDENTIAL_EXPOSURE, Severity.HIGH, "192.168.1.50",
            evidence={"username": "admin"}),
        _ev(EventType.KERBEROS_ROASTING, Severity.CRITICAL, "10.0.0.5",
            evidence={"accounts": "larry.doe, jr"}),
        _ev(EventType.DNS_TUNNELING, Severity.CRITICAL, "192.168.1.50",
            evidence={"base_domain": "exfil.example-evil.xyz"}),
        # no account named -> contributes no credential action
        _ev(EventType.NTLM_AUTHENTICATION, Severity.LOW, "192.168.1.50"),
    ]
    result = _result(
        external_ips={"45.33.32.156", "185.199.108.153"},
        threat_intel={"indicators": [
            {"indicator": "185.199.108.153", "kind": "ip", "malicious": True,
             "flagged_by": ["local-feeds"]},
            {"indicator": "203.0.113.9", "kind": "ip", "malicious": True,
             "flagged_by": ["otx"]},                              # TI-only, no event
            {"indicator": "evil.test", "kind": "domain", "malicious": True,
             "flagged_by": ["virustotal"]},
            {"indicator": "ab" * 32, "kind": "hash", "malicious": True, "flagged_by": ["otx"]},
            {"indicator": "8.8.8.8", "kind": "ip", "malicious": False, "flagged_by": []},
            {"indicator": "", "kind": "ip", "malicious": True, "flagged_by": []},   # no value
            {"indicator": "x", "kind": "url", "malicious": True, "flagged_by": []},  # unknown kind
        ]},
        file_transfers={"files": [{"sha256": "CD" * 32, "malicious": True,
                                   "malware_label": "Emotet"}]},
    )
    by = {(a["kind"], a["target"]): a for a in to_payload(build_plan(result, events, []))["actions"]}

    # external attacker, behaviour only -> L2, with every event type it drove
    brute = by[("block_ip", "45.33.32.156")]
    assert brute["level"] == "L2" and "BRUTE_FORCE" in brute["rationale"]
    assert brute["commands"]["nftables"] and brute["reversible"] is True
    # confirmed-malicious C2 also seen in an event -> L1 with both strands
    c2 = by[("block_ip", "185.199.108.153")]
    assert c2["level"] == "L1" and "local-feeds" in c2["rationale"] and "C2_BEACON" in c2["rationale"]
    # confirmed-malicious IP with no behavioural event -> L1, providers only
    assert by[("block_ip", "203.0.113.9")]["level"] == "L1"
    assert "203.0.113.9" not in {e for e in by[("block_ip", "203.0.113.9")]["evidence"]["event_types"]}
    # domains: TI-confirmed (L1) and the exfil tunnel (L2)
    assert by[("block_domain", "evil.test")]["level"] == "L1"
    assert by[("block_domain", "exfil.example-evil.xyz")]["level"] == "L2"
    # hashes: TI-confirmed (L1) and the carved malicious file (L2)
    assert by[("block_file_hash", "ab" * 32)]["level"] == "L1"
    assert by[("block_file_hash", "cd" * 32)]["level"] == "L2"
    # internal compromise -> isolate (L3, no firewall command)
    iso = by[("isolate_host", "192.168.1.50")]
    assert iso["level"] == "L3" and iso["commands"] == {} and iso["reversible"] is True
    # exposed credentials -> reset (L3, not reversible); the comma list split into two
    assert by[("reset_credential", "admin")]["level"] == "L3"
    assert by[("reset_credential", "admin")]["reversible"] is False
    assert ("reset_credential", "larry.doe") in by and ("reset_credential", "jr") in by
    # the benign 8.8.8.8 (malicious False) is never blocked
    assert ("block_ip", "8.8.8.8") not in by


def test_build_plan_is_empty_for_a_clean_capture():
    assert build_plan(_result(), []).actions == []
    assert to_payload(build_plan(_result(), None))["stats"]["total"] == 0


def test_build_plan_accepts_plain_string_fields():
    """Events usually carry enums, but the planner reads a value-or-str defensively."""
    event = SimpleNamespace(event_type="BRUTE_FORCE", severity="HIGH",
                            src_ip="203.0.113.7", dst_ip="", evidence={})
    plan = build_plan(_result(external_ips={"203.0.113.7"}), [event])
    assert plan.actions[0].target == "203.0.113.7"


def test_build_plan_truncates_at_the_cap(monkeypatch):
    monkeypatch.setattr(planner_mod, "_CAP", 2)
    events = [_ev(EventType.BRUTE_FORCE, Severity.HIGH, f"45.33.32.{i}", "192.168.1.50")
              for i in range(5)]
    result = _result(external_ips={f"45.33.32.{i}" for i in range(5)})
    plan = build_plan(result, events)
    assert len(plan.actions) == 2 and plan.truncated is True


def test_account_parsing_covers_each_shape():
    assert planner_mod._accounts({"account": ["a", "", "b"]}) == ["a", "b"]
    assert planner_mod._accounts({"principal": "corp\\\\svc"}) == ["corp\\\\svc"]
    assert planner_mod._accounts({"nothing": "here"}) == []
    assert planner_mod._accounts({}) == []
    # human-readable placeholders ("(unknown)", "(not recoverable...)") are not real
    # accounts — resetting them is noise, so they are dropped in both shapes
    assert planner_mod._accounts({"account": "(unknown)"}) == []
    assert planner_mod._accounts(
        {"accounts": ["gurpartap@patriots.in", "(not recoverable from this mechanism)"]}
    ) == ["gurpartap@patriots.in"]


def test_domain_parsing_prefers_base_domain_then_falls_through():
    assert planner_mod._domain_of({"base_domain": "A.Evil.XYZ."}) == "a.evil.xyz"
    assert planner_mod._domain_of({"qname": "sub.bad.test"}) == "sub.bad.test"
    assert planner_mod._domain_of({}) == ""


# ── formatter ────────────────────────────────────────────────────────────────────
def _payload(n=1, notice="do not enforce"):
    actions = [{"level": "L2", "kind": "block_ip", "target": f"1.1.1.{i}",
                "severity": "HIGH", "rationale": "scan source"} for i in range(n)]
    by_level = {"L2": n}
    return {"notice": notice, "stats": {"total": n, "by_level": by_level}, "actions": actions}


def test_formatter_blank_without_actions():
    assert response_lines(None) == []
    assert response_lines({"actions": []}) == []
    assert response_section({}) == ""


def test_formatter_lists_and_caps_actions():
    lines = response_lines(_payload(1))
    assert lines[0].startswith("Recommended 1 out-of-band action(s): 0 automatic, 1 supervised")
    assert "does not enforce" in lines[0]
    assert lines[1] == "  [L2 block_ip] 1.1.1.0 (HIGH): scan source"
    capped = response_lines(_payload(20))
    assert sum(1 for line in capped if line.startswith("  [")) == 15
    assert capped[-1] == "  ... and 5 more action(s)"


def test_formatter_section_includes_header_and_notice():
    section = response_section(_payload(1))
    assert section.startswith("=== RESPONSE PLAN (advisory, out-of-band) ===")
    assert "do not enforce" in section
    # a payload with actions but no notice still renders (header + lines, no notice line)
    section2 = response_section(_payload(1, notice=""))
    assert "RESPONSE PLAN" in section2 and "do not enforce" not in section2


@pytest.mark.parametrize("level,label", [
    (ResponseLevel.L1_AUTOMATIC, "automatic (confirmed)"),
    (ResponseLevel.L2_SUPERVISED, "supervised (review)"),
    (ResponseLevel.L3_APPROVAL, "human approval"),
])
def test_level_labels(level, label):
    assert level.label == label
