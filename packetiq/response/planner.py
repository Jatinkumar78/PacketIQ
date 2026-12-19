"""Build an advisory, out-of-band response plan from a finished analysis.

Everything here is derived from values the detectors and the optional threat-intel
pass already produced — external/internal IPs, event types, malicious file hashes,
confirmed indicators, exposed accounts. It **invents nothing** and **enforces
nothing**: the result is a list of recommendations for a separate enforcement
point (see :data:`~packetiq.response.models.PASSIVE_CAPTURE_NOTICE`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from packetiq.response import rules
from packetiq.response.models import (
    ActionKind,
    ResponseAction,
    ResponseLevel,
    ResponsePlan,
)

# Source IP (or external peer) of these is an attacker worth blocking downstream.
_EXTERNAL_ATTACK_EVENTS = frozenset(
    {"BRUTE_FORCE", "PORT_SCAN", "HOST_SCAN", "DOS_FLOOD", "HTTP_ATTACK", "C2_BEACON", "RAT_C2"}
)
# Presence of these marks an internal endpoint as compromised → isolate it.
_COMPROMISE_EVENTS = frozenset({"REVERSE_SHELL", "RAT_C2", "C2_BEACON", "WINRM_EXECUTION"})
# These expose an account → recommend a credential reset.
_CREDENTIAL_EVENTS = frozenset(
    {"CREDENTIAL_EXPOSURE", "KERBEROS_ROASTING", "NTLM_AUTHENTICATION"}
)
_ACCOUNT_KEYS = ("account", "username", "user", "principal", "accounts")
_DOMAIN_KEYS = ("base_domain", "domain", "qname", "name")

_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_LEVEL_ORDER = {"L1": 0, "L2": 1, "L3": 2}
_CAP = 200  # a defensive ceiling; one capture rarely yields this many targets


@dataclass
class _Signal:
    """Accumulated evidence for one target (IP / domain / hash / host / account)."""

    severity: str = "LOW"
    etypes: set = field(default_factory=set)
    confirmed: bool = False          # a threat-intel verdict, not just behaviour
    providers: list = field(default_factory=list)


def _etype(event) -> str:
    return str(getattr(event.event_type, "value", event.event_type) or "")


def _sevstr(event) -> str:
    return str(getattr(event.severity, "value", event.severity) or "")


def _worst(a: str, b: str) -> str:
    return a if _SEV_RANK.get(a, 4) <= _SEV_RANK.get(b, 4) else b


def _bump(table: dict, key: str, severity: str, etype: str = "") -> _Signal:
    sig = table.setdefault(key, _Signal())
    sig.severity = _worst(sig.severity, severity)
    if etype:
        sig.etypes.add(etype)
    return sig


def _is_named_account(value: str) -> bool:
    """A real account to reset — not a blank or a human-readable placeholder.

    Detectors record ``(unknown)`` / ``(not recoverable from this mechanism)`` when a
    credential was exposed but the account could not be named; a real username, UPN,
    ``DOMAIN\\user`` or ``HOST$`` never begins with ``(``. Resetting "(unknown)" is noise.
    """
    value = value.strip()
    return bool(value) and not value.startswith("(")


def _accounts(evidence: dict) -> list[str]:
    """Named account(s) from a credential event's evidence, or [] if none is named."""
    for key in _ACCOUNT_KEYS:
        val = evidence.get(key)
        if not val:
            continue
        raw = list(val) if isinstance(val, (list, tuple, set)) else str(val).split(",")
        return [str(v).strip() for v in raw if _is_named_account(str(v))]
    return []


def _domain_of(evidence: dict) -> str:
    for key in _DOMAIN_KEYS:
        val = evidence.get(key)
        if val:
            return str(val).strip().rstrip(".").lower()
    return ""


def _ti_malicious(ti: dict) -> tuple[dict, dict, dict]:
    """The confirmed-malicious indicators from a threat-intel payload, by kind."""
    ips: dict[str, list] = {}
    domains: dict[str, list] = {}
    hashes: dict[str, list] = {}
    buckets = {"ip": ips, "domain": domains, "hash": hashes}
    for ind in ti.get("indicators", []) or []:
        if not ind.get("malicious"):
            continue
        value = str(ind.get("indicator") or "")
        if not value:
            continue
        bucket = buckets.get(ind.get("kind"))
        if bucket is not None:
            bucket[value] = list(ind.get("flagged_by") or [])
    return ips, domains, hashes


def _malicious_hashes(file_transfers) -> dict[str, str]:
    """sha256 → label for files the carve flagged malicious."""
    out: dict[str, str] = {}
    files = file_transfers.get("files", []) if isinstance(file_transfers, dict) else []
    for f in files:
        if f.get("malicious"):
            digest = (f.get("sha256") or "").lower()
            if digest:
                out[digest] = f.get("malware_label") or f.get("name") or "malicious file"
    return out


def build_plan(result, events, chains=None) -> ResponsePlan:
    """Synthesise a :class:`ResponsePlan` from a finished analysis.

    ``chains`` is accepted for a uniform ``(result, events, chains)`` call signature
    across the 3.0 phases; the plan is driven by the typed events and the result
    summaries, which already fold in the correlation findings.
    """
    events = events or []
    external = {str(ip) for ip in (getattr(result, "external_ips", None) or ())}

    blocks: dict[str, _Signal] = {}
    isolate: dict[str, _Signal] = {}
    creds: dict[str, _Signal] = {}
    domains: dict[str, _Signal] = {}

    for event in events:
        etype = _etype(event)
        sev = _sevstr(event)
        peers = [p for p in (event.src_ip or "", event.dst_ip or "") if p]
        if etype in _EXTERNAL_ATTACK_EVENTS:
            for ip in peers:
                if ip in external:
                    _bump(blocks, ip, sev, etype)
        if etype in _COMPROMISE_EVENTS:
            for ip in peers:
                if ip not in external:
                    _bump(isolate, ip, sev, etype)
        if etype in _CREDENTIAL_EVENTS:
            for account in _accounts(event.evidence or {}):
                _bump(creds, account, sev, etype)
        if etype == "DNS_TUNNELING":
            domain = _domain_of(event.evidence or {})
            if domain:
                _bump(domains, domain, sev, etype)

    ti_ips, ti_domains, ti_hashes = _ti_malicious(getattr(result, "threat_intel", None) or {})
    for ip, providers in ti_ips.items():
        sig = _bump(blocks, ip, "CRITICAL")
        sig.confirmed = True
        sig.providers = providers
    for domain, providers in ti_domains.items():
        sig = _bump(domains, domain, "HIGH")
        sig.confirmed = True
        sig.providers = providers

    hashes = _malicious_hashes(getattr(result, "file_transfers", None) or {})
    hash_providers: dict[str, list] = {}
    for digest, providers in ti_hashes.items():
        hashes.setdefault(digest, "threat-intel match")
        hash_providers[digest] = providers

    actions: list[ResponseAction] = []
    actions += _block_ip_actions(blocks)
    actions += _block_domain_actions(domains)
    actions += _block_hash_actions(hashes, hash_providers)
    actions += _isolate_actions(isolate)
    actions += _credential_actions(creds)

    actions.sort(
        key=lambda a: (_SEV_RANK.get(a.severity, 4), _LEVEL_ORDER[a.level.value],
                       a.kind.value, a.target)
    )
    truncated = len(actions) > _CAP
    return ResponsePlan(
        actions=actions[:_CAP],
        generated_at=datetime.now(UTC).isoformat(),
        truncated=truncated,
    )


def _block_ip_actions(blocks: dict[str, _Signal]) -> list[ResponseAction]:
    out = []
    for ip in sorted(blocks):
        sig = blocks[ip]
        if sig.confirmed:
            level = ResponseLevel.L1_AUTOMATIC
            why = "flagged malicious by " + ", ".join(sig.providers)
            if sig.etypes:
                why += "; also seen in " + ", ".join(sorted(sig.etypes))
        else:
            level = ResponseLevel.L2_SUPERVISED
            why = "external source of " + ", ".join(sorted(sig.etypes))
        out.append(
            ResponseAction(
                kind=ActionKind.BLOCK_IP, level=level, target=ip, severity=sig.severity,
                rationale=why, reversible=True,
                evidence={"event_types": sorted(sig.etypes), "providers": sig.providers,
                          "confirmed": sig.confirmed},
                commands=rules.block_ip(ip), undo_commands=rules.unblock_ip(ip),
            )
        )
    return out


def _block_domain_actions(domains: dict[str, _Signal]) -> list[ResponseAction]:
    out = []
    for domain in sorted(domains):
        sig = domains[domain]
        if sig.confirmed:
            level = ResponseLevel.L1_AUTOMATIC
            why = "flagged malicious by " + ", ".join(sig.providers)
        else:
            level = ResponseLevel.L2_SUPERVISED
            why = "exfiltration domain (" + ", ".join(sorted(sig.etypes)) + ")"
        out.append(
            ResponseAction(
                kind=ActionKind.BLOCK_DOMAIN, level=level, target=domain, severity=sig.severity,
                rationale=why + " — sinkhole at your resolver/proxy", reversible=True,
                evidence={"event_types": sorted(sig.etypes), "providers": sig.providers,
                          "confirmed": sig.confirmed},
            )
        )
    return out


def _block_hash_actions(hashes: dict[str, str], providers: dict[str, list]) -> list[ResponseAction]:
    out = []
    for digest in sorted(hashes):
        confirmed = digest in providers
        level = ResponseLevel.L1_AUTOMATIC if confirmed else ResponseLevel.L2_SUPERVISED
        out.append(
            ResponseAction(
                kind=ActionKind.BLOCK_FILE_HASH, level=level, target=digest, severity="HIGH",
                rationale=f"{hashes[digest]} — add to your EDR/AV blocklist", reversible=True,
                evidence={"label": hashes[digest], "providers": providers.get(digest, []),
                          "confirmed": confirmed},
            )
        )
    return out


def _isolate_actions(isolate: dict[str, _Signal]) -> list[ResponseAction]:
    out = []
    for ip in sorted(isolate):
        sig = isolate[ip]
        out.append(
            ResponseAction(
                kind=ActionKind.ISOLATE_HOST, level=ResponseLevel.L3_APPROVAL, target=ip,
                severity=sig.severity,
                rationale="compromised internal host (" + ", ".join(sorted(sig.etypes))
                + ") — isolate via EDR/switch, human approval required",
                reversible=True,
                evidence={"event_types": sorted(sig.etypes)},
            )
        )
    return out


def _credential_actions(creds: dict[str, _Signal]) -> list[ResponseAction]:
    out = []
    for account in sorted(creds):
        sig = creds[account]
        out.append(
            ResponseAction(
                kind=ActionKind.RESET_CREDENTIAL, level=ResponseLevel.L3_APPROVAL, target=account,
                severity=sig.severity,
                rationale="credential exposed (" + ", ".join(sorted(sig.etypes))
                + ") — force a reset, human approval required",
                reversible=False,
                evidence={"event_types": sorted(sig.etypes)},
            )
        )
    return out
