"""
SIGMA Rule Generator.

Automatically generates deployable SIGMA detection rules from PacketIQ
analysis results. Each detected threat pattern produces one or more
SIGMA rules ready for direct import into SIEM platforms (Splunk, Elastic,
QRadar, Microsoft Sentinel).

Output: YAML-formatted SIGMA rules with full ATT&CK tagging.
Reference: https://github.com/SigmaHQ/sigma
"""

import uuid
from dataclasses import dataclass
from datetime import datetime

from packetiq.correlation.mitre import techniques_for_event
from packetiq.correlation.models import AttackChain
from packetiq.detection.models import DetectionEvent, EventType, Severity


@dataclass
class SigmaRule:
    title:       str
    rule_id:     str
    status:      str
    description: str
    level:       str        # informational / low / medium / high / critical
    tags:        list[str]
    logsource:   dict
    detection:   dict
    falsepositives: list[str]
    raw_yaml:    str        # pre-rendered YAML string


_LEVEL_MAP = {
    Severity.CRITICAL: "critical",
    Severity.HIGH:     "high",
    Severity.MEDIUM:   "medium",
    Severity.LOW:      "low",
}


# Data-driven templates for network-observed findings that do not need a bespoke
# builder. ``title`` interpolates {src}/{dst}/{port}; ``port`` is a fallback used
# only when the detector did not record one; ``fp`` is the false-positive list.
# ATT&CK tags are not listed here — they come from the tool's own MITRE map via
# SigmaGenerator._mitre_tags, so a rule can never disagree with the rest of the
# tool about which technique a finding maps to.
_GENERIC_NET_SPECS: dict = {
    EventType.RAT_C2: {
        "title": "Remote Access Trojan C2 — {src} → {dst}:{port}",
        "port": None,
        "fp": ["Sanctioned remote-support software (TeamViewer, AnyDesk, NetSupport) used by IT"],
    },
    EventType.TLS_ANOMALY: {
        "title": "Suspicious TLS Certificate — {src} → {dst}:{port}",
        "port": 443,
        "fp": ["Internal services with self-signed certificates", "Short-lived dev/test endpoints"],
    },
    EventType.MALICIOUS_FILE: {
        "title": "Known-Malicious File Transfer from {src}",
        "port": None,
        "fp": ["Security tooling deliberately moving malware samples to a sandbox"],
    },
    EventType.IOC_MATCH: {
        "title": "Threat-Intel Indicator Match — {src} → {dst}",
        "port": None,
        "fp": ["Stale indicators", "Shared hosting that also serves benign sites"],
    },
    EventType.SUSPICIOUS_FILE_TRANSFER: {
        "title": "Suspicious File Transfer from {src}",
        "port": 21,
        "fp": ["Legitimate FTP/TFTP deployment or backup workflows"],
    },
    EventType.REVERSE_SHELL: {
        "title": "Reverse Shell — {src} → {dst}:{port}",
        "port": None,
        "fp": ["Administrative shells over cleartext (should still be reviewed)"],
    },
    EventType.ENCODED_PAYLOAD: {
        "title": "Encoded Payload — {src} → {dst}:{port}",
        "port": None,
        "fp": ["Benign Base64/gzip content (email, APIs) — review the decoded preview"],
    },
    EventType.EXTRACTED_SECRET: {
        "title": "Secret Material Recovered on the Wire from {src}",
        "port": None,
        "fp": ["Test or CTF fixtures", "Deliberate key distribution over a trusted channel"],
    },
    EventType.DOS_FLOOD: {
        "title": "Denial-of-Service Flood — target {dst}:{port}",
        "port": None,
        "fp": ["Load / stress testing", "A client repeatedly retrying a dead service"],
    },
    EventType.ARP_SCAN: {
        "title": "ARP Sweep (Layer-2 Host Discovery) from {src}",
        "port": None,
        "fp": ["Asset-management and vulnerability scanners", "Network monitoring agents"],
    },
    EventType.ARP_SPOOFING: {
        "title": "ARP Cache Poisoning (Adversary-in-the-Middle) involving {src}",
        "port": None,
        "fp": ["HA/VRRP failover or NIC teaming legitimately moving an IP between MACs"],
    },
    EventType.SMB_LATERAL_MOVEMENT: {
        "title": "SMB Lateral Movement — {src} → {dst}:{port}",
        "port": 445,
        "fp": ["Administrative tooling (PsExec) used by IT", "Backup agents using admin shares"],
    },
    EventType.SMB_FILE_ACCESS: {
        "title": "SMB File Access — {src} → {dst}:{port}",
        "port": 445,
        "fp": ["Normal file-share usage", "Backup and software-deployment jobs"],
    },
    EventType.DCERPC_SUSPECT_BIND: {
        "title": "Suspicious DCE/RPC Bind — {src} → {dst}:{port}",
        "port": 135,
        "fp": ["Administrative tooling that legitimately binds svcctl/atsvc/drsuapi"],
    },
    EventType.DCERPC_RECON: {
        "title": "DCE/RPC Endpoint-Mapper Reconnaissance from {src}",
        "port": 135,
        "fp": ["Monitoring and inventory tools that query the endpoint mapper"],
    },
    EventType.LDAP_ENUMERATION: {
        "title": "LDAP Directory Enumeration from {src}",
        "port": 389,
        "fp": ["Directory-aware applications and administration", "Identity-sync agents"],
    },
    EventType.WINRM_EXECUTION: {
        "title": "WinRM Remote Execution — {src} → {dst}:{port}",
        "port": 5985,
        "fp": ["Sanctioned remote administration over WinRM / PowerShell Remoting"],
    },
    EventType.NTLM_AUTHENTICATION: {
        "title": "NTLM Authentication (relay-exposed) — {src} → {dst}:{port}",
        "port": None,
        "fp": ["Legacy applications that still require NTLM", "Normal workstation logons"],
    },
}


def _sq(value) -> str:
    """Render a value as a YAML single-quoted scalar.

    In single-quoted style the only escape is `''` for a literal quote, and a
    newline terminates the scalar — so both are handled here rather than
    trusted. These values come off the wire: a DNS label is a length-prefixed
    byte string, so a query name may legally contain a quote or a newline, and
    a capture carrying one made the exported rule unparseable
    (`yaml.safe_load` raised ParserError). SIGMA export exists to hand rules to
    a SIEM, so a rule that will not load is the feature failing on exactly the
    capture that provoked it. Applied to every interpolated value rather than
    only the ones that look risky — deciding which inputs are "safe enough" is
    the judgement that rots.
    """
    text = str(value).replace("\r", " ").replace("\n", " ")
    return "'" + text.replace("'", "''") + "'"


def _folded(value) -> str:
    """A value for a `>` block scalar, where a newline would end the block."""
    return str(value).replace("\r", " ").replace("\n", " ")


class SigmaGenerator:

    def generate(
        self,
        events: list[DetectionEvent],
        chains: list[AttackChain],
    ) -> list[SigmaRule]:
        """Generate SIGMA rules for all detection findings."""
        rules: list[SigmaRule] = []
        seen_keys: set[str] = set()

        for ev in events:
            key = f"{ev.event_type}:{ev.src_ip}:{ev.dst_ip}:{ev.dst_port}"
            if key in seen_keys:
                continue
            seen_keys.add(key)

            rule = self._rule_for_event(ev)
            if rule:
                rules.append(rule)

        for chain in chains:
            rule = self._rule_for_chain(chain)
            if rule:
                rules.append(rule)

        return rules

    # ── Per-event type templates ──────────────────────────────────────────

    def _rule_for_event(self, ev: DetectionEvent) -> SigmaRule | None:
        dispatch = {
            EventType.PORT_SCAN:           self._port_scan,
            EventType.HOST_SCAN:           self._host_scan,
            EventType.BRUTE_FORCE:         self._brute_force,
            EventType.C2_BEACON:           self._c2_beacon,
            EventType.JA3_ANOMALY:         self._ja3_anomaly,
            EventType.DNS_ANOMALY:         self._dns_anomaly,
            EventType.DNS_TUNNELING:       self._dns_tunneling,
            EventType.CREDENTIAL_EXPOSURE: self._credential_exposure,
            EventType.ICMP_TUNNELING:      self._icmp_tunneling,
            EventType.PROTOCOL_MISUSE:     self._protocol_misuse,
            EventType.SUSPICIOUS_FLAGS:    self._suspicious_flags,
            EventType.HTTP_ATTACK:         self._http_attack,
            EventType.KERBEROS_USER_ENUM:  self._kerberos_user_enum,
            EventType.KERBEROS_BRUTE_FORCE: self._kerberos_brute_force,
            EventType.KERBEROS_ROASTING:   self._kerberos_roasting,
            EventType.KERBEROS_ANOMALY:    self._kerberos_anomaly,
        }
        fn = dispatch.get(ev.event_type)
        if fn:
            return fn(ev)
        # Everything else that is a network-observed finding routes through a
        # single data-driven builder; only truly unmapped types return None.
        spec = _GENERIC_NET_SPECS.get(ev.event_type)
        if spec:
            return self._generic_net(ev, spec)
        return None

    # ── Rule builders ─────────────────────────────────────────────────────

    def _port_scan(self, ev: DetectionEvent) -> SigmaRule:
        ports = ev.evidence.get("ports_probed", ev.evidence.get("distinct_ports", "?"))
        return self._net_rule(
            title       = f"Port Scan from {ev.src_ip}",
            description = (
                f"Port scanning from {ev.src_ip} — {ports} distinct ports probed. "
                "Apply a count(dst_port) by src_ip > 15 within 60s aggregation in your SIEM."
            ),
            level       = _LEVEL_MAP[ev.severity],
            tags        = ["attack.reconnaissance", "attack.t1046"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
    condition: selection""",
            falsepositives = ["Legitimate network scanners", "IT asset discovery tools", "Security auditing"],
        )

    def _host_scan(self, ev: DetectionEvent) -> SigmaRule:
        return self._net_rule(
            title       = f"Host Scan (Horizontal) from {ev.src_ip}",
            description = (
                f"Same-port probe across multiple hosts from {ev.src_ip}, indicative of host discovery. "
                "Apply a count(dst_ip) by src_ip > 10 within 120s aggregation in your SIEM."
            ),
            level       = _LEVEL_MAP[ev.severity],
            tags        = ["attack.reconnaissance", "attack.t1018"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        dst_port: {ev.dst_port or 0}
    condition: selection""",
            falsepositives = ["Network monitoring", "Load balancer health checks"],
        )

    def _brute_force(self, ev: DetectionEvent) -> SigmaRule:
        svc = ev.evidence.get("service", ev.protocol or "service")
        return self._auth_rule(
            title       = f"Brute Force Attack on {svc} from {ev.src_ip}",
            description = (
                f"Brute-force {svc} login attempts from {ev.src_ip} — "
                f"{ev.evidence.get('total_syns', '?')} attempts detected. "
                "Apply a count() by src_ip > 6 within 60s aggregation in your SIEM."
            ),
            level       = _LEVEL_MAP[ev.severity],
            tags        = ["attack.credential_access", "attack.t1110", "attack.t1110.001"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        dst_port: {ev.dst_port or 22}
        event_type: 'authentication_failure'
    condition: selection""",
            falsepositives = ["Misconfigured automation", "Password reset loops"],
        )

    def _c2_beacon(self, ev: DetectionEvent) -> SigmaRule:
        interval = ev.evidence.get("mean_interval_secs", 60)
        jitter   = ev.evidence.get("jitter_pct", 0)
        return self._net_rule(
            title       = f"C2 Beacon Traffic — {ev.src_ip} to {ev.dst_ip}:{ev.dst_port}",
            description = (
                f"Highly regular outbound connection from {ev.src_ip} to "
                f"{ev.dst_ip}:{ev.dst_port} every ~{interval:.0f}s (±{jitter}% jitter). "
                "Consistent with automated C2 beaconing; correlate repeated connections in your SIEM."
            ),
            level       = _LEVEL_MAP[ev.severity],
            tags        = ["attack.command_and_control", "attack.t1071", "attack.t1071.001", "attack.t1132"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        dst_ip: {_sq(ev.dst_ip or "*")}
        dst_port: {ev.dst_port or 443}
    condition: selection""",
            falsepositives = ["Heartbeat / keepalive traffic", "NTP synchronization", "Update checks"],
        )

    def _ja3_anomaly(self, ev: DetectionEvent) -> SigmaRule:
        malware  = ev.evidence.get("malware", "Unknown malware")
        ja3_hash = ev.evidence.get("ja3_hash", "")
        return self._net_rule(
            title       = f"Malicious TLS Fingerprint ({malware}) from {ev.src_ip}",
            description = f"TLS ClientHello JA3 hash {ja3_hash} matches known {malware} tooling.",
            level       = "critical",
            tags        = ["attack.command_and_control", "attack.t1573", "attack.t1573.002"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        tls.ja3: {_sq(ja3_hash)}
    condition: selection""",
            falsepositives = ["Custom TLS libraries that coincidentally match this hash"],
        )

    def _dns_anomaly(self, ev: DetectionEvent) -> SigmaRule:
        domain = ev.evidence.get("domain", ev.dst_ip or "")
        return self._dns_rule(
            title       = f"Suspicious DNS Query from {ev.src_ip}",
            description = f"High-entropy or DGA-pattern domain queried: {domain}",
            level       = _LEVEL_MAP[ev.severity],
            tags        = ["attack.command_and_control", "attack.t1071.004"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        dns.question.name|contains: {_sq(domain[:40])}
    condition: selection""",
            falsepositives = ["CDN domains", "Tracking pixels", "DNSSEC records"],
        )

    def _dns_tunneling(self, ev: DetectionEvent) -> SigmaRule:
        return self._dns_rule(
            title       = f"DNS Tunneling — {ev.src_ip}",
            description = f"Excessively long DNS queries from {ev.src_ip}, consistent with data exfiltration via DNS.",
            level       = "high",
            tags        = ["attack.exfiltration", "attack.t1048", "attack.t1071.004"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        dns.question.name|re: '.{{50,}}'
    condition: selection""",
            falsepositives = ["Legitimate long domain names", "DNSSEC/DANE validation"],
        )

    def _credential_exposure(self, ev: DetectionEvent) -> SigmaRule:
        cred_type = ev.evidence.get("protocol", ev.protocol or "credential")
        return self._net_rule(
            title       = f"Cleartext Credentials ({cred_type}) from {ev.src_ip}",
            description = f"Credential material detected in plaintext {ev.protocol} traffic from {ev.src_ip}.",
            level       = _LEVEL_MAP[ev.severity],
            tags        = ["attack.credential_access", "attack.t1552", "attack.t1552.001"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        dst_port: {ev.dst_port or 80}
        protocol: {_sq((ev.protocol or "HTTP").lower())}
    filter:
        dst_ip|cidr: '10.0.0.0/8'
    condition: selection and not filter""",
            falsepositives = ["Internal test systems", "Legacy applications without TLS"],
        )

    def _icmp_tunneling(self, ev: DetectionEvent) -> SigmaRule:
        return self._net_rule(
            title       = f"ICMP Tunneling from {ev.src_ip}",
            description = f"High-volume ICMP data flow from {ev.src_ip} — likely covert channel.",
            level       = "high",
            tags        = ["attack.exfiltration", "attack.t1048.003", "attack.t1095"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        protocol: 'ICMP'
    condition: selection""",
            falsepositives = ["Network diagnostic tools", "Ping sweeps"],
        )

    def _protocol_misuse(self, ev: DetectionEvent) -> SigmaRule:
        return self._net_rule(
            title       = f"Protocol Misuse — {ev.src_ip} → {ev.dst_ip}:{ev.dst_port}",
            description = ev.description,
            level       = _LEVEL_MAP[ev.severity],
            tags        = ["attack.lateral_movement", "attack.t1021", "attack.defense_evasion", "attack.t1036"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        dst_port: {ev.dst_port or 445}
    filter:
        dst_ip|cidr: '10.0.0.0/8'
    condition: selection and not filter""",
            falsepositives = ["IT administrative access", "Monitoring tools"],
        )

    def _suspicious_flags(self, ev: DetectionEvent) -> SigmaRule:
        scan_type = ev.evidence.get("scan_type", "XMAS")
        flags     = ev.evidence.get("tcp_flags", scan_type)
        return self._net_rule(
            title       = f"Suspicious TCP Flags ({scan_type}) from {ev.src_ip}",
            description = f"{scan_type} scan detected from {ev.src_ip} (flags: {flags}).",
            level       = "high",
            tags        = ["attack.reconnaissance", "attack.t1046", "attack.defense_evasion"],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(ev.src_ip)}
        tcp.flags: {_sq(flags)}
    condition: selection""",
            falsepositives = ["Network testing tools", "Buggy TCP stacks"],
        )

    # ── ATT&CK tags from the tool's own mapping ───────────────────────────

    def _mitre_tags(self, event_type: EventType) -> list[str]:
        """SIGMA ``attack.*`` tags derived from PacketIQ's authoritative MITRE
        map, so a rule's tags always match the technique the rest of the tool
        reports for the same finding (tactic tag + technique tag, de-duped)."""
        tags: list[str] = []
        for t in techniques_for_event(event_type):
            tactic    = "attack." + t.tactic_name.lower().replace(" ", "_").replace("-", "_")
            technique = "attack." + t.technique_id.lower()
            for tag in (tactic, technique):
                if tag not in tags:
                    tags.append(tag)
        return tags

    def _win_rule(self, title, description, level, tags, detection_yaml, falsepositives) -> SigmaRule:
        return self._build(title, description, level, tags,
                           {"product": "windows", "service": "security"}, detection_yaml, falsepositives)

    # ── Generic network-observed finding (data-driven via _GENERIC_NET_SPECS) ─

    def _generic_net(self, ev: DetectionEvent, spec: dict) -> SigmaRule:
        port  = ev.dst_port or spec.get("port") or 0
        title = spec["title"].format(src=ev.src_ip, dst=ev.dst_ip or "*", port=port or "*")
        lines = ["    selection:", f"        src_ip: {_sq(ev.src_ip)}"]
        if ev.dst_ip:
            lines.append(f"        dst_ip: {_sq(ev.dst_ip)}")
        if port:
            lines.append(f"        dst_port: {port}")
        lines.append("    condition: selection")
        return self._net_rule(
            title          = title,
            description    = ev.description,
            level          = _LEVEL_MAP[ev.severity],
            tags           = self._mitre_tags(ev.event_type),
            detection_yaml = "\n".join(lines),
            falsepositives = spec["fp"],
        )

    # ── Web exploitation ──────────────────────────────────────────────────

    def _http_attack(self, ev: DetectionEvent) -> SigmaRule:
        return self._build(
            title          = f"Web Exploitation Attempt — {ev.src_ip} → {ev.dst_ip or '*'}",
            description    = ev.description,
            level          = _LEVEL_MAP[ev.severity],
            tags           = self._mitre_tags(ev.event_type),
            logsource      = {"category": "webserver"},
            detection_yaml = f"""\
    selection:
        c-ip: {_sq(ev.src_ip)}
    condition: selection""",
            falsepositives = ["Authorised vulnerability scanners / WAF testing", "Penetration testing"],
        )

    # ── Active Directory authentication (Windows Security event log) ───────
    # PacketIQ reads these off Kerberos on the wire; the rule is expressed
    # against the equivalent Windows Security events so it drops straight into a
    # SIEM. Status/encryption codes are the documented Windows values.

    def _kerberos_user_enum(self, ev: DetectionEvent) -> SigmaRule:
        return self._win_rule(
            title          = f"Kerberos User Enumeration from {ev.src_ip}",
            description     = (
                f"{ev.description} Maps to Windows Security event 4768 (AS-REQ) answered with "
                "status 0x6 (principal unknown); aggregate distinct TargetUserName by IpAddress in your SIEM."
            ),
            level          = _LEVEL_MAP[ev.severity],
            tags           = self._mitre_tags(ev.event_type),
            detection_yaml = f"""\
    selection:
        EventID: 4768
        Status: '0x6'
        IpAddress: {_sq(ev.src_ip)}
    condition: selection""",
            falsepositives = ["A user mistyping a username", "Scripts referencing a decommissioned account"],
        )

    def _kerberos_brute_force(self, ev: DetectionEvent) -> SigmaRule:
        return self._win_rule(
            title          = f"Kerberos Password Spraying from {ev.src_ip}",
            description     = (
                f"{ev.description} Maps to Windows Security event 4771 with status 0x18 "
                "(pre-authentication failed); aggregate distinct TargetUserName by IpAddress in your SIEM."
            ),
            level          = _LEVEL_MAP[ev.severity],
            tags           = self._mitre_tags(ev.event_type),
            detection_yaml = f"""\
    selection:
        EventID: 4771
        Status: '0x18'
        IpAddress: {_sq(ev.src_ip)}
    condition: selection""",
            falsepositives = ["A service account with a stale password after a rotation", "Misconfigured automation"],
        )

    def _kerberos_roasting(self, ev: DetectionEvent) -> SigmaRule:
        return self._win_rule(
            title          = f"Kerberoasting — RC4 Service Ticket Request near {ev.src_ip}",
            description     = (
                f"{ev.description} Maps to Windows Security event 4769 with RC4 ticket encryption "
                "(0x17) for a non-machine service account — the Kerberoasting signature."
            ),
            level          = "high",
            tags           = self._mitre_tags(ev.event_type),
            detection_yaml = """\
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
    filter_machine:
        ServiceName|endswith: '$'
    filter_krbtgt:
        ServiceName: 'krbtgt'
    condition: selection and not 1 of filter_*""",
            falsepositives = ["Legacy applications that genuinely require RC4", "Service accounts not yet migrated to AES"],
        )

    def _kerberos_anomaly(self, ev: DetectionEvent) -> SigmaRule:
        return self._win_rule(
            title          = f"Kerberos Encryption Downgrade (RC4) from {ev.src_ip}",
            description     = (
                f"{ev.description} Maps to Windows Security event 4768/4769 requesting RC4 "
                "(0x17) where modern domain members negotiate AES — a deliberate downgrade."
            ),
            level          = _LEVEL_MAP[ev.severity],
            tags           = self._mitre_tags(ev.event_type),
            detection_yaml = f"""\
    selection:
        EventID:
            - 4768
            - 4769
        TicketEncryptionType: '0x17'
        IpAddress: {_sq(ev.src_ip)}
    condition: selection""",
            falsepositives = ["Genuine legacy systems that only support RC4"],
        )

    def _rule_for_chain(self, chain: AttackChain) -> SigmaRule:
        technique_tags = [
            f"attack.{t.technique_id.lower()}"
            for t in chain.mitre_techniques[:5]
        ]
        title = f"Attack Chain — {chain.name}"
        attacker = next(iter(sorted(chain.attacker_ips)), "*")
        return self._net_rule(
            title       = title,
            description = (
                f"{chain.description} — Attacker: {attacker}. Confidence: {chain.confidence:.0%}. "
                f"Correlate {len(chain.events)}+ distinct event types from this source in your SIEM."
            ),
            level       = _LEVEL_MAP[chain.severity],
            tags        = ["attack.lateral_movement", *technique_tags],
            detection_yaml = f"""\
    selection:
        src_ip: {_sq(attacker)}
    condition: selection""",
            falsepositives = ["Penetration testing", "Red team exercises"],
        )

    # ── YAML scaffold helpers ─────────────────────────────────────────────

    def _net_rule(self, title, description, level, tags, detection_yaml, falsepositives) -> SigmaRule:
        return self._build(title, description, level, tags,
                           {"category": "network_connection"}, detection_yaml, falsepositives)

    def _auth_rule(self, title, description, level, tags, detection_yaml, falsepositives) -> SigmaRule:
        return self._build(title, description, level, tags,
                           {"category": "authentication"}, detection_yaml, falsepositives)

    def _dns_rule(self, title, description, level, tags, detection_yaml, falsepositives) -> SigmaRule:
        return self._build(title, description, level, tags,
                           {"category": "dns"}, detection_yaml, falsepositives)

    def _build(self, title, description, level, tags, logsource, detection_yaml, falsepositives) -> SigmaRule:
        rule_id  = str(uuid.uuid4())
        tag_list = "\n".join(f"    - {t}" for t in tags)
        fp_list  = "\n".join(f"    - {f}" for f in falsepositives)
        ls_lines = "\n".join(f"    {k}: {v}" for k, v in logsource.items())
        today    = datetime.now().strftime("%Y/%m/%d")
        # Quote the title — names can contain ':' (e.g. "Attack Chain: ...") or
        # other YAML-significant characters that would otherwise break parsing.
        title_yaml = '"' + title.replace("\\", "\\\\").replace('"', '\\"') + '"'

        description = _folded(description)

        yaml = f"""\
title: {title_yaml}
id: {rule_id}
status: experimental
description: >
    {description}
    Auto-generated by PacketIQ.
author: PacketIQ
date: {today}
logsource:
{ls_lines}
detection:
{detection_yaml}
falsepositives:
{fp_list}
level: {level}
tags:
{tag_list}
"""
        return SigmaRule(
            title          = title,
            rule_id        = rule_id,
            status         = "experimental",
            description    = description,
            level          = level,
            tags           = tags,
            logsource      = logsource,
            detection      = {},
            falsepositives = falsepositives,
            raw_yaml       = yaml,
        )
