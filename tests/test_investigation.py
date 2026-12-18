"""Investigation graph (PacketIQ 3.0, Phase 5).

The builder is pure synthesis over values already extracted, so these drive it with small
``SimpleNamespace`` results and detection-event stand-ins and assert the typed nodes, the
typed edges and — the point of the phase — the observed-vs-inferred provenance. The shared
formatter (``copilot.investigation``) is covered here too, since it is pure text over the
same payload.
"""

from __future__ import annotations

from types import SimpleNamespace

from packetiq.copilot.investigation import investigation_lines, investigation_section
from packetiq.investigation import build_graph, to_payload
from packetiq.investigation.graph import _Builder
from packetiq.investigation.models import GraphEdge, GraphNode


def _event(src, dst, etype="BRUTE_FORCE", sev="HIGH", port=None, proto="tcp"):
    return SimpleNamespace(src_ip=src, dst_ip=dst, event_type=etype, severity=sev,
                           dst_port=port, protocol=proto)


def _result(**kw):
    return SimpleNamespace(
        dns_resolutions=kw.get("dns_resolutions", {}),
        file_transfers=kw.get("file_transfers", {}),
        winrm=kw.get("winrm", {}),
        kerberos=kw.get("kerberos", {}),
        host_names=kw.get("host_names", {}),
        threat_intel=kw.get("threat_intel", {}))


def _edges(graph):
    return {(e.src_type, e.src_value, e.dst_type, e.dst_value, e.rel_type): e for e in graph.edges}


# ── models ────────────────────────────────────────────────────────────────────
def test_node_and_edge_keys():
    assert GraphNode("ip", "1.1.1.1").key == ("ip", "1.1.1.1")
    assert GraphEdge("ip", "a", "ip", "b", "attacked").key == ("ip", "a", "ip", "b", "attacked")


def test_to_payload_counts_types_rels_and_inferred():
    graph = build_graph(
        _result(dns_resolutions={"1.1.1.1": ["evil.test"]}),
        [_event("10.0.0.1", "10.0.0.2")])
    payload = to_payload(graph)
    assert payload["stats"]["entities"] == len(payload["nodes"])
    assert payload["stats"]["relationships"] == len(payload["edges"])
    assert payload["stats"]["inferred"] == 1                       # the one attacked edge
    assert payload["stats"]["by_type"]["ip"] == 3                  # two attackers + the DNS ip
    assert payload["stats"]["by_rel"]["resolved_to"] == 1


# ── attack edges (inferred) ────────────────────────────────────────────────────
def test_attack_edges_fold_events_and_are_inferred():
    events = [
        _event("10.0.0.9", "10.0.0.5", "BRUTE_FORCE", "HIGH", port=5985),
        _event("10.0.0.9", "10.0.0.5", "ROASTING", "CRITICAL", port=88),
    ]
    edges = _edges(build_graph(_result(), events))
    atk = edges[("ip", "10.0.0.9", "ip", "10.0.0.5", "attacked")]
    assert atk.observed is False                                   # INFERRED
    assert atk.attributes["event_types"] == ["BRUTE_FORCE", "ROASTING"]
    assert atk.attributes["severity"] == "CRITICAL"               # the worst of the two
    assert atk.attributes["count"] == 2
    assert atk.attributes["dst_ports"] == [88, 5985]
    assert atk.attributes["protocols"] == ["tcp"]


def test_attack_edges_skip_blank_and_self_pairs():
    events = [
        _event("", "10.0.0.5"),                 # blank src
        _event("10.0.0.9", ""),                 # blank dst
        _event("10.0.0.9", "10.0.0.9"),         # self
        _event("10.0.0.9", "10.0.0.5", port=None, proto=""),   # no port / no proto
    ]
    graph = build_graph(_result(), events)
    attacked = [e for e in graph.edges if e.rel_type == "attacked"]
    assert len(attacked) == 1
    assert attacked[0].attributes["dst_ports"] == [] and attacked[0].attributes["protocols"] == []


def test_lower_severity_does_not_override():
    events = [_event("a", "b", sev="CRITICAL"), _event("a", "b", sev="LOW")]
    atk = _edges(build_graph(_result(), events))[("ip", "a", "ip", "b", "attacked")]
    assert atk.attributes["severity"] == "CRITICAL"


# ── DNS edges (observed) ───────────────────────────────────────────────────────
def test_dns_edges_are_observed_and_skip_blanks():
    graph = build_graph(_result(dns_resolutions={"1.2.3.4": ["evil.test", ""], "": ["x.test"]}), [])
    edges = _edges(graph)
    assert edges[("domain", "evil.test", "ip", "1.2.3.4", "resolved_to")].observed is True
    assert all(e.dst_value != "" for e in graph.edges)            # the blank ip key produced nothing


# ── file edges (observed) ──────────────────────────────────────────────────────
def test_file_edges_server_and_client():
    ft = {"files": [{"sha256": "ab" * 32, "name": "x.exe", "file_type": "PE", "server": "1.2.3.4",
                     "client": "10.0.0.5", "server_port": 80, "malicious": True, "size": 9}]}
    graph = build_graph(_result(file_transfers=ft), [])
    edges = _edges(graph)
    assert ("ip", "1.2.3.4", "file", "ab" * 32, "served_file") in edges
    assert ("ip", "10.0.0.5", "file", "ab" * 32, "downloaded_file") in edges
    file_node = next(n for n in graph.nodes if n.type == "file")
    assert file_node.label == "PE" and file_node.attributes["malicious"] is True


def test_file_edges_tolerate_missing_pieces():
    # not a dict -> no files; a file with no sha -> skipped; a file with no server/client -> node only
    assert build_graph(_result(file_transfers=[]), []).nodes == []
    ft = {"files": [{"sha256": "", "name": "n"}, {"sha256": "cd" * 32, "file_type": "ELF"}]}
    graph = build_graph(_result(file_transfers=ft), [])
    assert [n.value for n in graph.nodes] == ["cd" * 32]
    assert graph.edges == []


# ── identities (observed) ──────────────────────────────────────────────────────
def test_identities_from_winrm_and_kerberos_merge_one_user():
    result = _result(
        winrm={"targets": ["10.0.0.5"], "accounts": [{"domain": "directory", "user": "Larry.Doe",
                                                       "workstation": "KALI"}]},
        kerberos={"valid_accounts": {"larry.doe": 1},
                  "asrep_hashes": {"larry.doe": "$krb5asrep$23$larry.doe@DIRECTORY.THM:aa$bb"}})
    graph = build_graph(result, [])
    users = [n for n in graph.nodes if n.type == "user"]
    assert len(users) == 1                                        # Larry.Doe / larry.doe folded
    assert users[0].attributes["confirmed_in_ad"] is True
    assert users[0].attributes["asrep_roastable"] is True
    edges = _edges(graph)
    assert edges[("user", "larry.doe", "ip", "10.0.0.5", "authenticated_to")].observed is True
    assert ("user", "larry.doe", "domain", "directory", "member_of") in edges
    assert ("user", "larry.doe", "domain", "DIRECTORY.THM", "member_of") in edges   # realm from hash


def test_identities_skip_blank_user_and_domainless():
    result = _result(winrm={"targets": [], "accounts": [{"user": ""}, {"user": "bob"}]},
                     kerberos={"asrep_hashes": {"carol": "no-realm-here"}})
    graph = build_graph(result, [])
    users = sorted(n.value for n in graph.nodes if n.type == "user")
    assert users == ["bob", "carol"]
    assert [e for e in graph.edges if e.rel_type == "member_of"] == []    # no domain, no realm


# ── host labels + threat-intel annotation ──────────────────────────────────────
def test_host_labels_only_fill_empty_existing_nodes():
    result = _result(dns_resolutions={"1.1.1.1": ["a.test"]},
                     host_names={"1.1.1.1": "web01", "9.9.9.9": "ghost", "": "x"})
    nodes = {n.value: n for n in build_graph(result, []).nodes}
    assert nodes["1.1.1.1"].label == "web01"       # existing ip node labelled
    assert "9.9.9.9" not in nodes                   # no node existed -> not created


def test_threat_intel_annotates_only_matching_nodes():
    result = _result(
        dns_resolutions={"1.2.3.4": ["evil.test"]},
        threat_intel={"indicators": [
            {"indicator": "1.2.3.4", "kind": "ip", "malicious": True, "flagged_by": 3},
            {"indicator": "evil.test", "kind": "domain", "malicious": False},   # not malicious
            {"indicator": "nope", "kind": "ip", "malicious": True},             # no such node
            {"indicator": "x", "kind": "weird", "malicious": True},             # unknown kind
        ]})
    nodes = {n.value: n for n in build_graph(result, []).nodes}
    assert nodes["1.2.3.4"].attributes["malicious"] is True
    assert nodes["1.2.3.4"].attributes["threat_flagged_by"] == 3
    assert "malicious" not in nodes["evil.test"].attributes


def test_node_enrichment_merges_label_and_attributes():
    # The same user seen twice: the second pass fills attributes without wiping the label.
    result = _result(
        winrm={"targets": [], "accounts": [{"domain": "d", "user": "sam", "workstation": "WS"}]},
        kerberos={"valid_accounts": {"sam": 1}, "asrep_hashes": {}})
    user = next(n for n in build_graph(result, []).nodes if n.type == "user")
    assert user.label == "d\\sam"                         # kept from the winrm pass
    assert user.attributes["workstation"] == "WS" and user.attributes["confirmed_in_ad"] is True


def test_build_graph_with_no_events_is_empty():
    assert build_graph(_result()).nodes == []            # events defaults to []


def test_user_principal_normalised_across_forms():
    # A ``DOMAIN\\user`` value and a ``user@REALM`` value both reduce to the bare account.
    result = _result(
        winrm={"targets": [], "accounts": [{"domain": "CORP", "user": "CORP\\alice"}]},
        kerberos={"valid_accounts": {"bob@CORP.LOCAL": 1}, "asrep_hashes": {}})
    users = sorted(n.value for n in build_graph(result, []).nodes if n.type == "user")
    assert users == ["alice", "bob"]


def test_builder_guards_and_label_enrichment():
    b = _Builder()
    b.node("ip", "")                            # blank value -> never added
    b.node("ip", "1.1.1.1")                     # created with an empty label
    b.node("ip", "1.1.1.1", label="web01")      # enrich: fills the empty label
    b.node("ip", "1.1.1.1", label="other")      # label already set -> not overwritten
    b.edge("ip", "1.1.1.1", "ip", "", "x", observed=True)   # blank endpoint -> never added
    graph = b.graph()
    assert [n.value for n in graph.nodes] == ["1.1.1.1"]
    assert graph.nodes[0].label == "web01"
    assert graph.edges == []


# ── formatter (copilot.investigation) ──────────────────────────────────────────
def test_formatter_is_blank_when_graph_is_empty():
    assert investigation_lines({}) == []
    assert investigation_lines(None) == []
    assert investigation_section({}) == ""


def test_formatter_renders_each_relationship_kind():
    result = _result(
        dns_resolutions={"1.2.3.4": ["evil.test"]},
        file_transfers={"files": [{"sha256": "ab" * 32, "name": "x.exe", "file_type": "PE",
                                   "server": "1.2.3.4", "client": "10.0.0.5"}]},
        winrm={"targets": ["10.0.0.5"], "accounts": [{"domain": "dir", "user": "larry"}]},
        host_names={"10.0.0.5": "DC01"})
    payload = to_payload(build_graph(result, [_event("10.0.0.9", "10.0.0.5", "ROASTING", "CRITICAL")]))
    lines = investigation_lines(payload)
    joined = "\n".join(lines)
    assert lines[0].startswith("7 entities") or "entities" in lines[0]
    assert "ATTACKED: 10.0.0.9 -> DC01 (ROASTING; CRITICAL) [inferred]" in joined
    assert "AUTH: dir\\larry -> DC01 (WinRM/NTLM)" in joined
    assert "MEMBER: dir\\larry in dir" in joined
    assert "FILE: 1.2.3.4 served x.exe" in joined and "FILE: DC01 downloaded x.exe" in joined
    assert "DNS: evil.test -> 1.2.3.4" in joined

    section = investigation_section(payload)
    assert section.startswith("=== INVESTIGATION GRAPH")
    assert "inferred" in section


def test_formatter_caps_file_and_dns_lines():
    dns = {f"10.0.0.{i}": [f"d{i}.test"] for i in range(12)}      # 12 DNS edges > cap of 8
    payload = to_payload(build_graph(_result(dns_resolutions=dns), []))
    lines = investigation_lines(payload)
    dns_lines = [line for line in lines if line.startswith("DNS:")]
    assert len(dns_lines) == 8
    assert any(line.startswith("... and 4 more") for line in lines)


def test_formatter_falls_back_to_value_without_a_node_label():
    # A payload whose edges reference a value with no matching node row -> show the raw value.
    payload = {"nodes": [], "edges": [
        {"src_type": "ip", "src_value": "5.5.5.5", "dst_type": "ip", "dst_value": "6.6.6.6",
         "rel_type": "attacked", "observed": False, "attributes": {"event_types": [], "severity": "LOW"}}],
        "stats": {"entities": 0, "relationships": 1, "inferred": 1, "by_type": {}, "by_rel": {}}}
    joined = "\n".join(investigation_lines(payload))
    assert "ATTACKED: 5.5.5.5 -> 6.6.6.6 (activity; LOW) [inferred]" in joined
