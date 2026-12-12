"""
Every EventType must emit a deployable, pySigma-valid SIGMA rule.

This guards the SIGMA generator's *coverage* (no detection type silently
produces no rule) and keeps its ATT&CK tags tied to the tool's own MITRE map
rather than hand-typed per rule.
"""

import pytest

from packetiq.correlation.mitre import techniques_for_event
from packetiq.detection.models import DetectionEvent, EventType, Severity
from packetiq.sigma import generator as sigma_gen
from packetiq.sigma.generator import SigmaGenerator

pytest.importorskip("sigma.collection")


def _event(event_type: EventType, **over) -> DetectionEvent:
    base = dict(
        event_type=event_type,
        severity=Severity.HIGH,
        src_ip="10.0.0.5",
        description=f"{event_type.value} finding observed in the capture.",
        dst_ip="203.0.113.9",
        dst_port=445,
        protocol="tcp",
        evidence={"service": "MSSQLSvc/db01", "domain": "evil.example.com"},
    )
    base.update(over)
    return DetectionEvent(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize("event_type", list(EventType), ids=lambda e: e.value)
def test_every_event_type_emits_a_pysigma_valid_rule(event_type: EventType):
    from sigma.collection import SigmaCollection

    rules = SigmaGenerator().generate([_event(event_type)], [])
    assert rules, f"{event_type.value} produced no SIGMA rule"
    coll = SigmaCollection.from_yaml(rules[0].raw_yaml)
    assert len(coll.rules) == 1
    assert rules[0].tags, f"{event_type.value} rule carries no ATT&CK tags"


def test_tags_are_taken_from_the_mitre_map():
    # A rule's technique tags must be exactly the tool's own mapping for that
    # event type — not something invented in the generator.
    rule = SigmaGenerator().generate([_event(EventType.KERBEROS_ROASTING)], [])[0]
    expected = {"attack." + t.technique_id.lower()
                for t in techniques_for_event(EventType.KERBEROS_ROASTING)}
    assert expected <= set(rule.tags)


def test_kerberoasting_rule_carries_the_rc4_signature():
    rule = SigmaGenerator().generate([_event(EventType.KERBEROS_ROASTING)], [])[0]
    assert "4769" in rule.raw_yaml and "0x17" in rule.raw_yaml


def test_generic_rule_without_destination_is_still_valid():
    # Exercises the no-dst_ip / no-port path in _generic_net.
    from sigma.collection import SigmaCollection

    rule = SigmaGenerator().generate(
        [_event(EventType.ARP_SCAN, dst_ip=None, dst_port=None)], [])[0]
    assert "dst_ip:" not in rule.raw_yaml
    assert "src_ip" in rule.raw_yaml
    SigmaCollection.from_yaml(rule.raw_yaml)


def test_unmapped_event_type_degrades_to_no_rule(monkeypatch):
    # A type with no dispatch entry and no generic spec yields nothing rather
    # than raising — the graceful path for any future EventType.
    monkeypatch.setattr(sigma_gen, "_GENERIC_NET_SPECS", {})
    rules = SigmaGenerator().generate([_event(EventType.ARP_SCAN)], [])
    assert rules == []
