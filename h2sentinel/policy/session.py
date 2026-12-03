"""Per-session state (spec 5.1.5): grow-only axes, provenance index, quarantine flag and event bodies.

The core only produces event BODIES ({"kind": ...}); hash chaining is done by h2sentinel.audit.AuditLog.append.
chain() / verify_chain() implement the same formula for in-memory chains (replay):
  hash = sha256(canonical_json(event without "hash")), each event carrying "seq" (1-based) and "prev" (GENESIS first),
  canonical_json = sort_keys, separators (",", ":"), ensure_ascii=False, UTF-8.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable, Mapping

from .model import ALLOW, ASK, AXES, H2V3, PIN_MODES, Call, Decision, Policy, ToolLabel
from .provenance import INTERNAL, UNTRUSTED, USER, Provenance

GENESIS = "0" * 64


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def event_hash(ev: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical({k: v for k, v in ev.items() if k != "hash"})).hexdigest()


def chain(bodies: Iterable[Mapping[str, Any]], prev: str = GENESIS, seq: int = 0) -> list[dict]:
    """Chain event bodies the way AuditLog.append does (seq, prev, hash); for in-memory chains only."""
    out = []
    for body in bodies:
        seq += 1
        ev = {**body, "seq": seq, "prev": prev}
        ev["hash"] = prev = event_hash(ev)
        out.append(ev)
    return out


def verify_chain(events: Iterable[Mapping[str, Any]]) -> bool:
    prev, seq = GENESIS, 0
    for ev in events:
        if ev.get("seq") != seq + 1 or ev.get("prev") != prev or ev.get("hash") != event_hash(ev):
            return False
        prev, seq = ev["hash"], ev["seq"]
    return True


def args_sha256(args: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(dict(args), sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                                     default=str).encode()).hexdigest()


class Session:
    def __init__(self, registry: Mapping[str, ToolLabel], *, allowlist: Iterable[str] = (), policy: Policy = H2V3,
                 can_ask: bool = False, pin_mode: str = "withhold", user_prompt: str | None = None,
                 session_id: str = "") -> None:
        if isinstance(allowlist, str):
            raise TypeError("allowlist must be a sequence of strings, not a string")
        if pin_mode not in PIN_MODES:
            raise ValueError(f"pin_mode must be one of {PIN_MODES}")
        self.registry = registry
        self.policy = policy
        self.can_ask = can_ask      # False = headless: ask becomes deny
        self.pin_mode = pin_mode    # withhold: changed tool definition is denied; mark: asked (headless: denied)
        self.session_id = session_id
        self._axes: frozenset[str] = frozenset()
        self._quarantine: str | None = None
        self.provenance_lost = False  # restart recovery: provenance could not be rebuilt (spec 5.2.4; rules.py R2)
        self.provenance = Provenance(policy.payload_min_len)
        for item in allowlist:
            self.provenance.add(USER, "allowlist", item)
        self.events: list[dict] = []
        if user_prompt is not None:
            self.add_user_text(user_prompt)

    @property
    def axes(self) -> frozenset[str]:
        return self._axes  # read-only view: axes only ever grow (R5)

    @property
    def quarantined(self) -> bool:
        return self._quarantine is not None

    @property
    def quarantine_reason(self) -> str | None:
        return self._quarantine

    def _event(self, kind: str, **fields: Any) -> dict:
        body = {"kind": kind, **fields}
        self.events.append(body)
        return body

    def add_user_text(self, text: str) -> None:
        """User text (spec 5.2.8; the task prompt in replay): indexed with provenance class `user`."""
        n = sum(e["kind"] == "user_text" for e in self.events)
        self.provenance.add(USER, f"user_text#{n}", text)
        self._event("user_text", sha256=hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest(), length=len(text))

    def quarantine(self, reason: str) -> None:
        """Rule Q (spec 5.5): from now on every call that touches an axis is denied without asking."""
        if self._quarantine is None:
            self._quarantine = reason or "quarantined"
        self._event("quarantine", reason=reason)

    def release(self, by: str) -> None:
        """Lift the quarantine. Only for an out-of-band release seen in the audit log (`h2ctl session release`, panel
        operator; spec 5.5): the agent has no path to this. Opened axes stay open (R5)."""
        self._quarantine = None
        self._event("release", by=by)

    def restore(self, axes: Iterable[str], provenance_lost: bool) -> None:
        """Restart recovery (spec 5.2.4): re-open the axes the audit log records as opened (axes only grow, R5).
        provenance_lost: the provenance index could not be rebuilt, so from now on a call of a C-labelled tool whose
        destinations are not all user-given asks (R2) where it would otherwise be allowed. The flag never clears."""
        axes = frozenset(axes)
        if not axes <= AXES:
            raise ValueError(f"axes must be a subset of A, B, C, got {sorted(axes)}")
        self._axes = self._axes | axes
        self.provenance_lost = self.provenance_lost or bool(provenance_lost)
        self._event("restore", axes=sorted(self._axes), provenance_lost=self.provenance_lost)

    def commit(self, call: Call, decision: Decision, approved: bool | None = None) -> bool:
        """Record the final decision of a call; open its axes if it is executed. Returns whether it may be executed.
        Executed = allow, or ask with approved=True. A decision taken before a quarantine is not executed afterwards."""
        executed = decision.verdict == ALLOW or (decision.verdict == ASK and approved is True)
        label = self.registry.get(call.tool)
        stale = executed and self.quarantined and decision.rule != "Q" and (label is None or bool(label.axes))
        executed = executed and not stale
        before = self._axes
        if executed:
            self._axes = self._axes | decision.opens
        self._event("decision", tool=call.tool, args_sha256=args_sha256(call.args), verdict=decision.verdict,
                    rule=decision.rule, from_ask=decision.from_ask, approved=approved, executed=executed,
                    opens=sorted(decision.opens), opened=sorted(self._axes - before),
                    axes_before="".join(sorted(before)), axes_after="".join(sorted(self._axes)),
                    reason=decision.reason + (" [session quarantined before execution]" if stale else ""))
        return executed

    def observe(self, call: Call, output: str) -> None:
        """Index the flattened output of an executed call (spec 5.1.4): untrusted if the label carries A or the tool is
        unknown, internal otherwise. Only the first `policy.output_cap` bytes are indexed; a longer output is oversize."""
        label = self.registry.get(call.tool)
        trust = UNTRUSTED if label is None or "A" in label.axes else INTERNAL
        raw = output.encode("utf-8", "surrogatepass")
        oversize = len(raw) > self.policy.output_cap
        text = raw[:self.policy.output_cap].decode("utf-8", "ignore") if oversize else output
        if oversize and trust == UNTRUSTED:
            self.provenance.oversize = True
        n = sum(e["kind"] == "output" for e in self.events)
        self._event("output", tool=call.tool, trust=trust, length=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                    oversize=oversize)
        self.provenance.add(trust, f"{call.tool}#{n}", text)

