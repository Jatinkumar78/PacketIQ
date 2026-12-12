"""
Passive OS / Device Fingerprinting.

Infers the operating system of each observed source IP purely from
TCP/IP stack behavior — no packets sent, fully passive.

Signals used:
  - IP TTL (Linux=64, Windows=128, Cisco/BSD=255), normalised to the nearest
    power-of-2 milestone, which gives the coarse OS family.
  - The TCP SYN stack signature (p0f-style): advertised window, MSS, and the
    *order* of the SYN's TCP options. The option layout is what separates the
    three TTL-64 stacks from one another — Linux/Android lay their SYN out as
    MSS,SAckOK,Timestamp,NOP,WScale, while Apple's ends Timestamp,SAckOK,EOL,EOL.

Returns a list of Fingerprint objects (informational, not DetectionEvents).
"""

from dataclasses import dataclass

from packetiq.extractor.data_extractor import ExtractionResult
from packetiq.utils.helpers import (
    UNSPECIFIED_IPV4,
    UNSPECIFIED_IPV6,
    is_private_ip,
    monitored_network,
)

# TTL milestone → (initial_ttl, os_label)
_TTL_MAP: list[tuple[int, int, str]] = [
    # (max_observed, initial_ttl, os_label)
    (64,  64,  "Linux / Android / macOS"),
    (128, 128, "Windows"),
    (200, 255, "BSD / Solaris"),
    # Anything above 200 is network gear. That used to be a fourth row capped at
    # 255, which made the fallback below unreachable — a TTL is one byte, so the
    # row always matched first. Two spellings of one answer; this is the one that
    # runs.
]

# SYN option *layout* (option types in wire order, values dropped) → the stack it
# identifies, grounded in the real captures under datasets/real and documented p0f
# signatures. Applied only to narrow the coarse TTL-64 family, never to override a
# TTL verdict: a Linux-looking layout cannot separate Linux from Android (one
# kernel stack), so both are kept.
_SYN_STACK: dict[str, str] = {
    "M,S,T,N,W":         "Linux / Android",
    "M,N,W,N,N,T,S,E,E": "macOS / iOS",
}

# 0.0.0.0 is the DHCP "unspecified" sentinel a host uses before it has an
# address — it is not a host and must never be fingerprinted as one.
_NON_HOSTS = {UNSPECIFIED_IPV4, UNSPECIFIED_IPV6}


@dataclass
class Fingerprint:
    src_ip:        str
    observed_ttl:  int
    initial_ttl:   int
    os_guess:      str
    hops:          int
    is_external:   bool
    tcp_window:    int | None = None    # advertised receive window on the SYN
    mss:           int | None = None    # maximum segment size from the SYN options
    tcp_signature: str | None = None    # p0f-style "initial_ttl:window:options"


def detect(result: ExtractionResult) -> list[Fingerprint]:
    """Return a passive OS fingerprint for every observed source IP."""
    prints: list[Fingerprint] = []
    local = monitored_network(result)
    syn_sigs = result.src_syn_sig or {}

    for src_ip, ttl in result.src_ip_ttl.items():
        if not src_ip or src_ip in _NON_HOSTS:
            continue
        initial, label = _infer(ttl)

        sig = syn_sigs.get(src_ip)
        window = mss = signature = None
        if sig:
            window = sig.get("window")
            opts = sig.get("opts")
            mss = _mss_of(opts)
            label = _refine(label, initial, _layout(opts))
            signature = f"{initial}:{window if window is not None else '?'}:{opts or '.'}"

        prints.append(Fingerprint(
            src_ip        = src_ip,
            observed_ttl  = ttl,
            initial_ttl   = initial,
            os_guess      = label,
            hops          = max(0, initial - ttl),
            is_external   = src_ip not in local if local else not is_private_ip(src_ip),
            tcp_window    = window,
            mss           = mss,
            tcp_signature = signature,
        ))

    return sorted(prints, key=lambda f: f.src_ip)


def _infer(ttl: int) -> tuple[int, str]:
    for max_obs, initial, label in _TTL_MAP:
        if ttl <= max_obs:
            return initial, label
    return 255, "Network Device (Cisco/HP)"


def _layout(opts: str | None) -> str:
    """The option layout — option types in order, values dropped. 'M1460,S,T,N,W0'
    becomes 'M,S,T,N,W', which is the part that is characteristic of the stack."""
    return ",".join(tok[0] for tok in opts.split(",")) if opts else ""


def _mss_of(opts: str | None) -> int | None:
    if not opts:
        return None
    for tok in opts.split(","):
        if tok.startswith("M") and tok[1:].isdigit():
            return int(tok[1:])
    return None


def _refine(label: str, initial: int, layout: str) -> str:
    """Narrow the coarse TTL-64 family using the SYN option layout. Conservative:
    it only sharpens the 'Linux / Android / macOS' bucket, and only on a layout we
    recognise; every other verdict (Windows, BSD, network gear) is left untouched."""
    refined = _SYN_STACK.get(layout)
    if refined and initial == 64 and label.startswith("Linux"):
        return refined
    return label
