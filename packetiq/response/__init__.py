"""Advisory, out-of-band response planning (PacketIQ 3.0, Phase 7).

PacketIQ captures passively and never enforces. :func:`build_plan` turns a finished
analysis into a prioritised, evidence-tied :class:`ResponsePlan` of recommendations
for a separate enforcement point; :func:`to_payload` serialises it for the store,
the copilot contexts and the web panel.
"""

from packetiq.response.models import (
    PASSIVE_CAPTURE_NOTICE,
    ActionKind,
    ResponseAction,
    ResponseLevel,
    ResponsePlan,
    to_payload,
)
from packetiq.response.planner import build_plan

__all__ = [
    "ActionKind",
    "PASSIVE_CAPTURE_NOTICE",
    "ResponseAction",
    "ResponseLevel",
    "ResponsePlan",
    "build_plan",
    "to_payload",
]
