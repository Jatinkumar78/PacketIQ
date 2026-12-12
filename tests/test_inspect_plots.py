"""Field-value plots for the packet inspector.

The aggregator is pure: every number it returns is a straight count of the packets
handed in, so these tests pin the bucketing and the honest-empty behaviour without
touching a pcap. `dns_qname_len` is the one scapy-facing helper and is checked for
its None paths too, since a non-DNS or malformed packet must degrade, not raise.
"""

from packetiq import inspect as ins


def test_empty_input_yields_empty_plots_not_an_error():
    out = ins.build_plot_data([])
    assert out == {"total": 0, "bucket_secs": 0.0, "throughput": [],
                   "size_hist": [], "dns_qlen_hist": []}


def test_plot_data_counts_packets_into_time_size_and_dns_buckets():
    # (time, length, dns_qlen) — a 10-second span, sizes across three bins,
    # two DNS query names (one short, one tunnelling-long).
    rows = [
        (1000.0, 64, None),
        (1002.0, 540, None),
        (1005.0, 1514, None),
        (1010.0, 90, 12),      # short DNS name
        (1010.0, 1200, 140),   # very long DNS name → the 100+ bin
    ]
    out = ins.build_plot_data(rows)
    assert out["total"] == 5
    assert out["bucket_secs"] > 0
    assert sum(b["packets"] for b in out["throughput"]) == 5
    assert sum(b["bytes"] for b in out["throughput"]) == 64 + 540 + 1514 + 90 + 1200
    # size histogram: 64→"0-99", 90→"0-99", 540→"300-599", 1200→"1200-1513", 1514→"1514+"
    sizes = {b["x"]: b["count"] for b in out["size_hist"]}
    assert sizes["0-99"] == 2 and sizes["300-599"] == 1 and sizes["1200-1513"] == 1 and sizes["1514+"] == 1
    # DNS query-length histogram: only the two DNS rows count
    qh = {b["x"]: b["count"] for b in out["dns_qlen_hist"]}
    assert qh["0-15"] == 1 and qh["100+"] == 1
    assert sum(b["count"] for b in out["dns_qlen_hist"]) == 2


def test_a_capture_with_no_timespan_still_produces_a_single_bucket():
    rows = [(0.0, 100, None), (0.0, 200, None)]   # no usable timestamps
    out = ins.build_plot_data(rows)
    assert out["bucket_secs"] == 1.0
    assert len(out["throughput"]) == 1 and out["throughput"][0]["packets"] == 2
    assert out["dns_qlen_hist"] == []             # no DNS rows → no DNS plot


def test_dns_qname_len_reads_the_query_name_and_degrades_on_anything_else():
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, UDP

    q = IP() / UDP() / DNS(rd=1, qd=DNSQR(qname="sub.example.com"))
    assert ins.dns_qname_len(q) == len("sub.example.com")

    # A DNS message carrying no question record.
    assert ins.dns_qname_len(IP() / UDP() / DNS(qd=None)) is None
    # Not a DNS packet at all.
    assert ins.dns_qname_len(IP() / UDP()) is None
    # Not even a packet — must return None rather than raising.
    assert ins.dns_qname_len(None) is None
