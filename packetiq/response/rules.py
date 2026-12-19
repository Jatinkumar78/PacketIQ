"""Out-of-band firewall rule text for IP-block actions.

These are **strings for an operator** (or their enforcement point) to apply —
PacketIQ never runs them. Three dialects are emitted so the recommendation is
usable on a Linux nftables or iptables host or a Windows Defender Firewall host.
Domain and file-hash blocks carry no command here: those belong to a resolver /
proxy or an EDR/AV, not a packet filter, and are surfaced as IOCs instead.
"""

from __future__ import annotations

_RULE_NAME = "packetiq-block"


def block_ip(ip: str) -> dict:
    """Drop inbound traffic from ``ip``, in each supported dialect."""
    return {
        "nftables": [f"nft add rule inet filter input ip saddr {ip} drop"],
        "iptables": [f"iptables -A INPUT -s {ip} -j DROP"],
        "windows": [
            f'netsh advfirewall firewall add rule name="{_RULE_NAME}-{ip}" '
            f"dir=in action=block remoteip={ip}"
        ],
    }


def unblock_ip(ip: str) -> dict:
    """The exact inverse of :func:`block_ip` — this is why a block is reversible."""
    return {
        "nftables": [f"nft delete rule inet filter input ip saddr {ip} drop"],
        "iptables": [f"iptables -D INPUT -s {ip} -j DROP"],
        "windows": [f'netsh advfirewall firewall delete rule name="{_RULE_NAME}-{ip}"'],
    }
