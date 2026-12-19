"""Data types for the PacketIQ response plan (3.0, Phase 7).

A response plan is a set of **advisory, out-of-band** actions derived from a
finished analysis. PacketIQ captures passively and cannot block anything inline;
every action here is a recommendation for a *separate* enforcement point
(firewall / EDR / SOAR) that a human reviews and applies. Nothing in this module
executes anything — see :data:`PASSIVE_CAPTURE_NOTICE`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class ResponseLevel(str, Enum):
    """How much human judgement an action needs before it is applied.

    The levels classify confidence and blast radius; they do **not** mean
    PacketIQ will act. Even an ``L1`` action is only ever handed to an operator
    or their enforcement point.
    """

    L1_AUTOMATIC = "L1"     # a confirmed-malicious indicator — safe to automate downstream
    L2_SUPERVISED = "L2"    # inferred from behaviour — review before applying
    L3_APPROVAL = "L3"      # no machine action — a human must act (isolate / reset)

    @property
    def label(self) -> str:
        return {
            "L1": "automatic (confirmed)",
            "L2": "supervised (review)",
            "L3": "human approval",
        }[self.value]


class ActionKind(str, Enum):
    BLOCK_IP = "block_ip"
    BLOCK_DOMAIN = "block_domain"
    BLOCK_FILE_HASH = "block_file_hash"
    ISOLATE_HOST = "isolate_host"
    RESET_CREDENTIAL = "reset_credential"


@dataclass
class ResponseAction:
    """One recommended response, tied to the evidence that motivates it."""

    kind: ActionKind
    level: ResponseLevel
    target: str
    severity: str = "MEDIUM"
    rationale: str = ""
    reversible: bool = True
    # What drove the recommendation (event types, threat-intel providers, …).
    evidence: dict = field(default_factory=dict)
    # Ready-to-apply command text per platform, for the operator's enforcement
    # point. Empty for actions with no machine command (host isolation, a
    # credential reset, a hash/domain IOC handled by EDR/AV or a resolver).
    commands: dict = field(default_factory=dict)
    undo_commands: dict = field(default_factory=dict)


#: The disclaimer carried on every plan. PacketIQ never blocks inline.
PASSIVE_CAPTURE_NOTICE = (
    "PacketIQ analyses traffic passively and cannot block anything inline. These are "
    "out-of-band recommendations for a separate enforcement point (firewall / EDR / SOAR); "
    "review before applying. Nothing here has been executed."
)


@dataclass
class ResponsePlan:
    actions: list = field(default_factory=list)   # list[ResponseAction]
    generated_at: str = ""
    truncated: bool = False
    notice: str = PASSIVE_CAPTURE_NOTICE


def to_payload(plan: ResponsePlan) -> dict:
    """A JSON-safe payload for the store, the copilot contexts and the web panel."""
    by_level: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    actions = []
    for a in plan.actions:
        by_level[a.level.value] = by_level.get(a.level.value, 0) + 1
        by_kind[a.kind.value] = by_kind.get(a.kind.value, 0) + 1
        actions.append(
            {
                "kind": a.kind.value,
                "level": a.level.value,
                "level_label": a.level.label,
                "target": a.target,
                "severity": a.severity,
                "rationale": a.rationale,
                "reversible": a.reversible,
                "evidence": a.evidence,
                "commands": a.commands,
                "undo_commands": a.undo_commands,
            }
        )
    return {
        "generated_at": plan.generated_at,
        "notice": plan.notice,
        "truncated": plan.truncated,
        "stats": {"total": len(plan.actions), "by_level": by_level, "by_kind": by_kind},
        "actions": actions,
    }
