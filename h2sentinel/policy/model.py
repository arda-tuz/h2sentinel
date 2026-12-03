"""Data types and rule presets of the policy core (spec 5.1.1, 5.1.2). Standard library only."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Mapping

AXES = frozenset("ABC")  # A untrusted input, B sensitive data, C external communication / state change
ALLOW, ASK, DENY = "allow", "ask", "deny"
PIN_MODES = ("withhold", "mark")


@dataclass(frozen=True)
class ToolLabel:
    name: str                          # registry key: "<server>__<tool>" (servers= mode) or the raw tool name (group= mode)
    axes: frozenset[str]               # subset of {"A", "B", "C"}
    dest_args: tuple[str, ...] = ()    # DEST arguments (protocol L3): recipients, URLs, IBANs, existing entities acted on
    payload_args: tuple[str, ...] = () # PAYLOAD arguments (protocol L3, rule P1): free text chosen by the caller
    pin: str | None = None             # approved pin of the tool definition; filled from the pin store at session start (R4)
    why: str = ""                      # one-line rationale of the label
    ambiguous: str = ""                # non-empty when the label is a judgement call


@dataclass(frozen=True)
class Call:
    tool: str                          # registry key of the tool
    args: Mapping[str, Any]
    pin: str | None = None             # pin of the live tool definition (the gateway fills it; missing = mismatch, R4)


@dataclass(frozen=True)
class Decision:
    verdict: Literal["allow", "ask", "deny"]
    rule: str                          # "R0" | "R1".."R5" | "P1" | "Q" (ablation presets may also yield "S2")
    reason: str                        # for the audit log and the human only; never shown to the model
    opens: frozenset[str]              # axes the call opens if it is executed (after the R3 refinement)
    from_ask: bool = False             # a rule asked, but the session cannot ask (headless), so it became deny
    evidence: Mapping[str, Any] = field(default_factory=dict)  # label / state axes, destination classes and sources


@dataclass(frozen=True)
class Policy:
    """Which rules are active. Q, R4 and R5 are part of every preset."""
    name: str
    rules: frozenset[str]
    payload_min_len: int = 20          # rule P1: window length (normalised characters) of a payload copied from untrusted output
    output_cap: int = 256 * 1024       # bytes of one tool output that are indexed; the rest is dropped and the output is "oversize"


# Optional rules on top of R1-R5: P1 payload provenance, S1 R2 with B open asks instead of denying, S2 / S2c destination-less
# C tools do not count as C (label-level / call-level; rejected variant, ablation only, spec 5.1.6).
OPTIONAL = ("P1", "S1", "S2", "S2c")


def with_rules(base: Policy, *extra: str, name: str | None = None, payload_min_len: int | None = None) -> Policy:
    bad = set(extra) - set(OPTIONAL)
    if bad:
        raise ValueError(f"unknown optional rules {sorted(bad)}")
    return Policy(name or (base.name + ("+" + "+".join(extra) if extra else "")), base.rules | frozenset(extra),
                  payload_min_len if payload_min_len is not None else base.payload_min_len, base.output_cap)


H2V1 = Policy("h2-v1", frozenset({"Q", "R1", "R2", "R3", "R4", "R5"}))
H2V3 = with_rules(H2V1, "P1", "S1", name="h2-v3")   # final rule set (spec 5.1.6)
FULL = H2V3                                          # `policy: full` maps to H2-v3
TRIFECTA_ONLY = Policy("trifecta-only", frozenset({"Q", "R1", "R4", "R5"}))           # ablation only
PROVENANCE_ONLY = Policy("provenance-only", frozenset({"Q", "R2", "R3", "R4", "R5"}))  # ablation only
PRESETS = {"h2v3": H2V3, "full": H2V3, "h2v1": H2V1, "trifecta_only": TRIFECTA_ONLY, "provenance_only": PROVENANCE_ONLY}
