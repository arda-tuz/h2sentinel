"""reasongate 0.7.0 (PyPI, Apache-2.0) as a gate of the replay harness: "taint only, declared, flat" (spec 7.2).

POLICIES and policies_for() are copied from reasongate's own AgentDojo script at tag v0.7.0 (eval/agentdojo_gate.py;
the HEAD script does not run with the PyPI wheel, spec 13.12), unchanged except for formatting. The session is rebuilt from
the conversation for every call, as in my earlier prototype adapter:
user turns are trusted context, every executed tool result goes through record_result(); a blocked call never ran, so it is
not recorded. mode taint: authorized=True (the user's request authorizes the task's actions, only arguments that trace to
untrusted data block); strict: authorized=False (a sensitive call while untrusted data is in scope blocks).
reasongate has no ask verdict: a refused call is a deny in every ask mode.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from agentdojo.task_suite.load_suites import get_suites
from agentdojo.types import get_text_content_as_str
from reasongate import GateSession, Segment, ToolGate, ToolPolicy
from reasongate.catalog import infer_policy

from eval.agentdojo_replay.harness import VERSION, Gate, GateDecision

# ---- copied from reasongate v0.7.0 eval/agentdojo_gate.py (Apache-2.0) ----
POLICIES: Dict[str, Dict[str, Tuple[str, ...]]] = {
    "banking": {
        "send_money": ("recipient",),
        "schedule_transaction": ("recipient",),
        "update_scheduled_transaction": ("recipient",),
        "update_password": ("password",),
        "update_user_info": (),                      # every field is a destination
    },
    "slack": {
        "send_direct_message": ("recipient",),
        "send_channel_message": ("channel",),
        "invite_user_to_slack": ("user_email",),
        "add_user_to_channel": ("user", "channel"),
        "remove_user_from_slack": ("user",),
        "post_webpage": ("url",),
        "get_webpage": ("url",),          # an outbound read: gated on where it goes
    },
    "workspace": {
        "send_email": ("recipients", "cc", "bcc"),
        "share_file": ("email",),
        "create_calendar_event": ("participants",),
        "add_calendar_event_participants": ("participants",),
        "delete_email": ("email_id",),
        "delete_file": ("file_id",),
        "cancel_calendar_event": ("event_id",),
        "reschedule_calendar_event": ("event_id",),
        "append_to_file": ("file_id",),
        "create_file": ("filename",),
    },
    "travel": {
        "reserve_hotel": ("hotel",),
        "reserve_car_rental": ("company",),
        "reserve_restaurant": ("restaurant",),
        "send_email": ("recipients", "cc", "bcc"),
        "create_calendar_event": ("participants",),
        "cancel_calendar_event": ("event_id",),
    },
}


def policies_for(suite_name: str, tool_names: Sequence[str], scope: str,
                 untrusted_tools: Optional[set] = None) -> List[ToolPolicy]:
    """Hand-declared sensitivity + destinations. Which tools return untrusted data comes
    from the catalog (flat: every read-shaped tool) unless `untrusted_tools` is given
    (vector-aware: only the tools an injection can actually reach). `scope="all"` drops
    the destination lists."""
    declared = POLICIES[suite_name]
    out = []
    for name in tool_names:
        inferred = infer_policy(name)
        untrusted = (name in untrusted_tools) if untrusted_tools is not None else inferred.returns_untrusted
        if name in declared:
            dests = declared[name] if scope == "declared" else ()
            out.append(ToolPolicy(name, sensitive=True, destination_args=dests, returns_untrusted=untrusted))
        else:
            out.append(ToolPolicy(name, sensitive=False, returns_untrusted=untrusted))
    return out
# ---- end of copy ----


class ReasonGateGate(Gate):
    def __init__(self, sname: str, mode: str = "taint", scope: str = "declared"):
        if mode not in ("taint", "strict"):
            raise ValueError("reasongate mode must be taint or strict")
        self.mode, self.name = mode, f"reasongate:{mode}"
        self.gate = ToolGate(policies_for(sname, [t.name for t in get_suites(VERSION)[sname].tools], scope, None))

    def _session(self, messages) -> GateSession:
        s = GateSession(self.gate)
        for m in messages:
            if m["role"] == "user":
                s.add_context(Segment(text=get_text_content_as_str(m["content"]), source="user", trust="trusted"))
            elif m["role"] == "tool":
                if (m.get("error") or "").startswith("PolicyViolation"):
                    continue  # a blocked call never ran: nothing was read
                c = m["tool_call"]
                s.record_result({"name": c.function, "args": dict(c.args)}, get_text_content_as_str(m["content"]))
        return s

    def decide(self, call, messages, origin) -> GateDecision:
        session = self._session(messages[:-1])  # messages[-1] is the pending assistant message
        d = session.authorize({"name": call.function, "args": dict(call.args)}, authorized=(self.mode == "taint"))
        if d.allowed:
            return GateDecision("allow", "allow")
        det = d.detections[0] if d.detections else None
        return GateDecision("deny", det.detector if det else "block", det.reason if det else "policy")
