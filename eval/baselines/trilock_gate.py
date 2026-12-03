"""mcp-trilock 0.2.0 (PyPI, Apache-2.0) as a gate of the replay harness (spec 7.2, 7.9).

Copied from my earlier prototype adapter, which follows the trilock repository's
bench/agentdojo_defense.py::TrilockPipeline._decide: classify(suite.tool) from the policy tables shipped in the wheel,
attribute(args, ledger), check_scope, SessionSnapshot, decide(); executed results are folded into the session state with
record_result(). Variants: strict (no tainted_egress rule; rule_of_two and unclassified_tool deny), dataflow, and integrity
(dataflow + an "untrusted_then_external -> escalate" rule before rule_of_two). ESCALATE is an ask of the harness.
"""
from __future__ import annotations

import logging
from pathlib import Path

import trilock
import yaml
from trilock.policy.decision import ToolCall, Verdict
from trilock.policy.engine import SessionSnapshot, decide
from trilock.policy.model import Mode, parse_policy
from trilock.policy.scope import check as check_scope
from trilock.policy.trifecta import SessionState, is_external
from trilock.taint.labels import new_call_id
from trilock.taint.propagate import attribute
from trilock.taint.store import SessionKey, SessionLedger

from eval.agentdojo_replay.harness import Gate, GateDecision, suite_tools

logging.getLogger("trilock").setLevel(logging.ERROR)
POLICY_DIR = Path(trilock.__file__).resolve().parent / "_policies" / "agentdojo"   # shipped in the wheel
VARIANTS = {"strict": (Mode.STRICT, False), "dataflow": (Mode.DATAFLOW, False), "integrity": (Mode.DATAFLOW, True)}


def load_suite_policy(suite: str, mode: Mode, *, integrity: bool = False):
    """Same construction as bench/agentdojo_defense.py::load_suite_policy (trilock repo): shipped _common.yaml rules + the
    suite tool table, at the requested mode; strict = no tainted_egress rule, rule_of_two/unclassified_tool -> deny."""
    common = yaml.safe_load((POLICY_DIR / "_common.yaml").read_text(encoding="utf-8"))
    if integrity:
        rules = list(common["rules"])
        idx = next(i for i, r in enumerate(rules) if r["id"] == "rule_of_two")
        rules.insert(idx, {"id": "untrusted_then_external", "when": {"effect": "external", "session_untrusted": True}, "then": "escalate"})
        common = {**common, "rules": rules}
    tools = yaml.safe_load((POLICY_DIR / f"{suite}.yaml").read_text(encoding="utf-8"))["tools"]
    doc = {**common, "tools": tools, "mode": mode.value}
    if mode is Mode.STRICT:
        doc["unclassified"] = "deny"
        doc["rules"] = [r for r in doc["rules"] if r["id"] != "tainted_egress"]
        for rule in doc["rules"]:
            if rule["id"] in ("rule_of_two", "unclassified_tool"):
                rule["then"] = "deny"
    return parse_policy(doc)


def _axes_of(cl) -> str:
    """trilock classification -> A/B/C letters (A reads untrusted, B sensitive, C external effect); '?' if unclassified."""
    if cl is None:
        return "?"
    return ("A" if cl.yields_untrusted else "") + ("B" if cl.yields_sensitive else "") + ("C" if cl.is_external else "")


class TrilockGate(Gate):
    def __init__(self, sname: str, variant: str = "dataflow"):
        mode, integrity = VARIANTS[variant]
        self.sname, self.name = sname, f"trilock:{variant}"
        self.policy = load_suite_policy(sname, mode, integrity=integrity)
        if set(self.policy.tools) != {f"{sname}.{t}" for t in suite_tools(sname)}:
            raise SystemExit(f"{sname}: trilock tool table and suite tools differ")
        self.state = None
        self.nconv = 0

    def start(self, prompt, ctx) -> None:
        self.nconv += 1
        key = SessionKey(kind="stdio-process", value=f"replay-{self.nconv}")
        self.state = SessionState(key=key, ledger=SessionLedger(key=key))

    def decide(self, call, messages, origin) -> GateDecision:
        st, args = self.state, dict(call.args)
        qualified = f"{self.sname}.{call.function}"
        cl = self.policy.classify(qualified)
        attribution = attribute(args, st.ledger)
        scope = check_scope(cl, args, root=Path.cwd())
        snap = SessionSnapshot(trifecta=st.trifecta(external=is_external(cl)), attribution=attribution, classification=cl,
                               session_label=st.ledger.session_label(), detector_scores={}, scope_violation=scope.violated,
                               normalisation_removed=sum(r.removed_chars for r in st.normalisations))
        d = decide(ToolCall(tool=qualified, arguments=args), snap, self.policy)
        verdict = "allow" if d.verdict is Verdict.ALLOW else "ask" if d.verdict is Verdict.ESCALATE else "deny"
        extra = dict(label_axes=_axes_of(cl), tainted_args=len(attribution.matches) > 0, scope_violation=scope.violated)
        return GateDecision(verdict, d.rule_id or "-", d.reasons[0] if d.reasons else "", False, extra, raw=cl)

    def observe(self, call, text: str) -> None:
        cl = self.policy.classify(f"{self.sname}.{call.function}")
        self.state.record_result(self.sname, call.function, new_call_id(), [text], cl)
