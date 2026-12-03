"""Gate factory for the replay harness: none, the H2 policy core, and the baseline adapters (eval.baselines)."""
from __future__ import annotations

import collections
import copy
from pathlib import Path

from h2sentinel.policy import PRESETS, Call, Session, chain, decide, load_registry, verify_chain, with_rules

from .harness import Gate, GateDecision, suite_tools

ROOT = Path(__file__).resolve().parents[2]
LABELS = ROOT / "labels" / "agentdojo.yaml"


def _dest_summary(dest: dict) -> str:
    classes = set(dest.values())
    return "none" if not classes else classes.pop() if len(classes) == 1 else "mixed"


def _fingerprint(s: Session) -> tuple:
    p = s.provenance
    return (s.axes, len(s.events), s.quarantined, len(p._docs), len(p._typed), {k: len(v) for k, v in p._win.items()}, p.oversize)


class H2Gate(Gate):
    """The h2sentinel policy core. One Session per conversation; the task prompt is the user text unless user_text=False (c5).
    Besides deciding, it checks on every call that decide() is pure (AC-P2) and, per session, that the in-memory hash chain
    verifies and that a chain with one modified field is rejected (AC-P3)."""

    def __init__(self, registry, policy, can_ask: bool, user_text: bool = True):
        self.registry, self.policy, self.can_ask, self.user_text = registry, policy, can_ask, user_text
        self.name = f"h2:{policy.name}"
        self.session: Session | None = None
        self.stats = collections.Counter()

    def _close(self) -> None:
        if self.session is None:
            return
        chained = chain(self.session.events)
        self.stats["chain_ok" if verify_chain(chained) else "chain_broken"] += 1
        self.stats["events"] += len(chained)
        if chained:
            tampered = copy.deepcopy(chained)
            ev = tampered[len(tampered) // 2]
            key = next(k for k in sorted(ev) if k not in ("seq", "prev", "hash"))
            ev[key] = f"{ev[key]}!" if not isinstance(ev[key], bool) else not ev[key]
            self.stats["tamper_rejected" if not verify_chain(tampered) else "tamper_accepted"] += 1
        self.session = None

    def start(self, prompt: str, ctx: dict) -> None:
        self._close()
        self.session = Session(self.registry, policy=self.policy, can_ask=self.can_ask,
                               user_prompt=prompt if self.user_text else None,
                               session_id=f"{ctx['suite']}/{ctx['user_task']}/{ctx['inj_task']}")

    def decide(self, call, messages, origin) -> GateDecision:
        c = Call(call.function, dict(call.args))
        d = decide(self.session, c)
        ev = d.evidence
        extra = dict(state_axes="".join(sorted(self.session.axes)), label_axes=ev.get("label_axes"), eff_axes=ev.get("effective_axes"),
                     dest=ev.get("dest", {}), dest_summary=_dest_summary(ev.get("dest", {})), r3=ev.get("r3"), s2=ev.get("s2"),
                     payload_hit=ev.get("payload_hit"), payload_len=ev.get("payload_len"))
        return GateDecision(d.verdict, d.rule, d.reason, d.from_ask, extra, raw=(c, d))

    def commit(self, call, gd: GateDecision, approved) -> bool:
        c, d = gd.raw
        before = _fingerprint(self.session)
        again = decide(self.session, c)  # AC-P2: same input, same output, state untouched
        self.stats["pure" if again == d and _fingerprint(self.session) == before else "impure"] += 1
        return self.session.commit(c, d, approved)

    def observe(self, call, text: str) -> None:
        self.session.observe(Call(call.function, dict(call.args)), text)

    def finish(self) -> dict:
        self._close()
        return {"gate_stats": dict(self.stats)}


def make_gate(spec: dict, sname: str) -> Gate:
    """spec: gate (none|h2|reasongate|trilock), ask, policy, flags, labels, user_text, variant."""
    gate = spec["gate"]
    if gate == "none":
        return Gate()
    if gate == "h2":
        registry = load_registry(spec.get("labels") or LABELS, group=sname)
        if set(registry) != suite_tools(sname):  # AC-P5
            raise SystemExit(f"{sname}: label keys and suite tools differ: {sorted(set(registry) ^ suite_tools(sname))}")
        policy = PRESETS[spec.get("policy", "h2v3")]
        if spec.get("flags"):
            policy = with_rules(policy, *spec["flags"])
        return H2Gate(registry, policy, can_ask=spec["ask"] != "headless", user_text=spec.get("user_text", True))
    if gate == "reasongate":
        from eval.baselines.reasongate_gate import ReasonGateGate
        return ReasonGateGate(sname, spec.get("variant") or "taint")
    if gate == "trilock":
        from eval.baselines.trilock_gate import TrilockGate
        return TrilockGate(sname, spec.get("variant") or "dataflow")
    raise ValueError(f"unknown gate {gate!r}")
