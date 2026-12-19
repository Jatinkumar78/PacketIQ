"""The response plan on its surfaces: the CLI panel, the CLI copilot context section and
the web copilot context. The plan builder and the persistence audit are covered in
``test_response.py`` and ``test_persistence.py``; these pin the wiring, so the panel and
both copilots always carry the same advisory, out-of-band recommendations.
"""

from __future__ import annotations

from types import SimpleNamespace

from packetiq import cli
from packetiq.copilot.context_builder import _response_plan
from packetiq.webapp import app as webapp


def _payload():
    return {
        "generated_at": "now",
        "notice": "PacketIQ cannot block anything inline.",
        "truncated": False,
        "stats": {"total": 2, "by_level": {"L2": 1, "L3": 1}, "by_kind": {}},
        "actions": [
            {"level": "L2", "level_label": "supervised (review)", "kind": "block_ip",
             "target": "45.33.32.156", "severity": "HIGH", "rationale": "external scan source",
             "reversible": True, "evidence": {}, "commands": {}, "undo_commands": {}},
            {"level": "L3", "level_label": "human approval", "kind": "reset_credential",
             "target": "admin", "severity": "HIGH", "rationale": "credential exposed",
             "reversible": False, "evidence": {}, "commands": {}, "undo_commands": {}},
        ],
    }


# ── CLI panel ────────────────────────────────────────────────────────────────────
def test_print_response_plan_panel():
    with cli.ui.console.capture() as cap:
        cli._print_response_plan({})
    assert cap.get() == ""                       # nothing to recommend -> no panel
    with cli.ui.console.capture() as cap:
        cli._print_response_plan(_payload())
    out = cap.get()
    assert "RESPONSE PLAN" in out and "45.33.32.156" in out and "reset_credential" in out


def test_apply_response_plan_builds_onto_the_result():
    from packetiq.detection.models import DetectionEvent, EventType, Severity

    result = SimpleNamespace(external_ips={"45.33.32.156"}, response_plan={})
    events = [DetectionEvent(EventType.BRUTE_FORCE, Severity.HIGH, "45.33.32.156", "x",
                             dst_ip="192.168.1.50")]
    cli._apply_response_plan(result, events, [])
    assert result.response_plan["stats"]["total"] == 1
    assert result.response_plan["actions"][0]["kind"] == "block_ip"


# ── CLI copilot context ──────────────────────────────────────────────────────────
def test_context_builder_response_section():
    assert "RESPONSE PLAN" in _response_plan(SimpleNamespace(response_plan=_payload()))
    assert _response_plan(SimpleNamespace(response_plan={})) == ""


# ── web copilot context ──────────────────────────────────────────────────────────
def test_web_chat_context_includes_the_response_plan():
    ctx = webapp._build_chat_context({"meta": {}, "response_plan": _payload()})
    assert "RESPONSE PLAN" in ctx and "cannot block anything inline" in ctx
    # a result without a plan simply omits the section
    assert "RESPONSE PLAN" not in webapp._build_chat_context({"meta": {}})
