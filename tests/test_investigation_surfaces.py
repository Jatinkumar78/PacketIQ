"""The investigation graph on its non-persistence surfaces: the CLI panel + apply step,
the CLI copilot context section, and the web copilot context section. The graph builder,
formatter and evidence-store persistence are covered in ``test_investigation.py`` and
``test_persistence.py``; these pin the wiring that feeds them.
"""

from __future__ import annotations

from types import SimpleNamespace

from packetiq import cli
from packetiq.copilot.context_builder import _investigation
from packetiq.investigation import build_graph, to_payload
from packetiq.webapp import app as webapp


def _result(**kw):
    base = dict(dns_resolutions={}, file_transfers={}, winrm={}, kerberos={}, host_names={},
                threat_intel={}, investigation_graph={})
    base.update(kw)
    return SimpleNamespace(**base)


def _populated_payload():
    result = _result(
        dns_resolutions={"1.2.3.4": ["evil.test"]},
        winrm={"targets": ["10.0.0.5"], "accounts": [{"domain": "dir", "user": "larry"}]})
    events = [SimpleNamespace(src_ip="10.0.0.9", dst_ip="10.0.0.5", event_type="ROASTING",
                              severity="CRITICAL", dst_port=88, protocol="tcp")]
    return to_payload(build_graph(result, events))


# ── CLI apply + panel ──────────────────────────────────────────────────────────
def test_apply_investigation_graph_sets_the_field():
    result = _result(dns_resolutions={"1.2.3.4": ["evil.test"]})
    events = [SimpleNamespace(src_ip="a", dst_ip="b", event_type="X", severity="HIGH",
                              dst_port=1, protocol="tcp")]
    cli._apply_investigation_graph(result, events, [])
    assert result.investigation_graph["stats"]["relationships"] >= 1
    assert result.investigation_graph["stats"]["inferred"] == 1


def test_print_investigation_graph_empty_and_populated():
    with cli.ui.console.capture() as cap:
        cli._print_investigation_graph({})
    assert cap.get() == ""

    with cli.ui.console.capture() as cap:
        cli._print_investigation_graph(_populated_payload())
    out = cap.get()
    assert "INVESTIGATION GRAPH" in out
    assert "ATTACKED" in out and "AUTH" in out


# ── CLI copilot context section ──────────────────────────────────────────────
def test_context_builder_investigation_section():
    assert "INVESTIGATION GRAPH" in _investigation(
        SimpleNamespace(investigation_graph=_populated_payload()))
    assert _investigation(SimpleNamespace(investigation_graph={})) == ""


# ── web copilot context section ──────────────────────────────────────────────
def test_web_chat_context_includes_the_graph():
    context = webapp._build_chat_context({"investigation_graph": _populated_payload()})
    assert "INVESTIGATION GRAPH" in context
    assert "ATTACKED:" in context


def test_web_chat_context_omits_an_empty_graph():
    context = webapp._build_chat_context({"investigation_graph": {}})
    assert "INVESTIGATION GRAPH" not in context
