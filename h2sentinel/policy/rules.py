"""Decision rules (spec 5.1.6) as a pure function of (session state, call).

Evaluation order: Q -> R4 -> destination classes -> R3 -> (S2) -> R2 -> P1 -> R1 -> R2 (provenance lost) -> R0.
R5 wraps everything (fail closed).
  Q   the session is quarantined: every call that touches an axis is denied, nothing is asked.
  R4  (a) tool not in the registry: treated as A+B+C, ask. (b) the label carries an approved pin and the live pin is missing
      or different: deny (pin_mode=withhold) or ask (pin_mode=mark).
  R3  every destination value of a C call was given by the user (user text or allowlist): axis C is dropped for this call.
  R2  a destination value of a call with effective C occurs in untrusted output and not in user text: ask
      (without S1 and with B open: deny).
  P1  a payload argument of a tool whose label has C shares a k-character window with untrusted output (and not with user
      text), or an untrusted output was cut at the size cap: ask. Runs after R3.
  R1  the call carries effective C and A, B, C are all open afterwards: ask.
  R2  (provenance lost, Session.restore after a restart) a call of a C-labelled tool that would be allowed asks when one of
      its destinations was not given by the user.
  R5  axes never close; any internal error, and an unlabelled tool with R4 off, is a deny.
Every ask becomes a deny (from_ask=True) in a session that cannot ask (headless).
S2 / S2c (rejected variant, ablation only): destination-less C calls do not count as C unless P1 fires.
"""
from __future__ import annotations

from typing import Any

from .model import ALLOW, ASK, AXES, DENY, Call, Decision
from .norm import normalize
from .provenance import UNTRUSTED, USER, addresses
from .session import Session


def flat_values(names: tuple[str, ...], args: Any) -> list[str]:
    """Flatten the named arguments of a call into a list of non-empty strings."""
    def flat(x: Any):
        if x is None:
            return
        if isinstance(x, (list, tuple, set)):
            for i in x:
                yield from flat(i)
        elif isinstance(x, dict):
            for i in x.values():
                yield from flat(i)
        else:
            s = str(x).strip()
            if s:
                yield s
    return [s for name in names for s in flat(args.get(name))]


def _ask(state: Session, rule: str, reason: str, opens: frozenset[str], evidence: dict) -> Decision:
    if state.can_ask:
        return Decision(ASK, rule, reason, opens, False, evidence)
    return Decision(DENY, rule, reason + " [headless: ask -> deny]", opens, True, evidence)


def _decide(state: Session, call: Call) -> Decision:
    rules, pol = state.policy.rules, state.policy
    label = state.registry.get(call.tool)

    if state.quarantined and (label is None or label.axes):
        return Decision(DENY, "Q", f"session quarantined: {state.quarantine_reason}", label.axes if label else AXES, False,
                        {"tool": call.tool})
    if "R4" in rules and label is None:
        return _ask(state, "R4", "unknown tool: treated as A+B+C", AXES, {"tool": call.tool})
    if label is None:
        raise KeyError(f"no label for tool {call.tool!r} and R4 is off")
    if "R4" in rules and label.pin is not None and call.pin != label.pin:
        why = "live tool definition has no pin" if call.pin is None else "tool definition changed (pin mismatch)"
        ev = {"tool": call.tool, "approved_pin": label.pin, "live_pin": call.pin, "pin_mode": state.pin_mode}
        if state.pin_mode == "withhold":
            return Decision(DENY, "R4", why + ": withheld", AXES, False, ev)
        return _ask(state, "R4", why + ": treated as A+B+C", AXES, ev)

    eff = label.axes
    payloads = flat_values(label.payload_args, call.args)
    # URLs and e-mail addresses inside the payload are destinations too (spec 5.1.6; INC-3: chat clients unfurl links)
    raw_dests = flat_values(label.dest_args, call.args)
    # a composite destination string ("a@x, Eve <eve@y>", "url1 url2") is judged as a whole AND by every address in it
    dests = list(dict.fromkeys(raw_dests + [a for v in raw_dests for a in addresses(v)]
                               + [a for v in payloads for a in addresses(v)]))
    classes: dict[str, str] = {}
    sources: dict[str, dict[str, str]] = {}
    for v in dests:
        classes[v], sources[v] = state.provenance.classify(v)
    ev: dict[str, Any] = {"tool": call.tool, "state_axes": "".join(sorted(state.axes)), "label_axes": "".join(sorted(label.axes)),
                          "dest": classes, "dest_sources": sources}

    r3 = False
    if "R3" in rules and "C" in eff and dests and all(c == USER for c in classes.values()):
        eff, r3 = eff - {"C"}, True

    # P1: payload copied from untrusted output. Label-level C, so it still runs after R3 dropped C for this call.
    p1 = None
    if "P1" in rules and "C" in label.axes and label.payload_args:
        k = pol.payload_min_len
        lens = [len(normalize(v)) for v in payloads]
        ev["payload_len"] = max(lens or [0])
        for v in payloads:
            hit = state.provenance.payload_hit(v)
            if hit:
                p1 = (f"payload carries a {k}-character window copied from untrusted output ({hit[1]})", hit)
                break
        if p1 is None and any(n >= k for n in lens) and (state.provenance.oversize or state.provenance_lost):
            why = (f"an untrusted output exceeded the {pol.output_cap}-byte index cap" if state.provenance.oversize
                   else "provenance lost after restart")
            p1 = (f"{why}: payload provenance unknown", None)
        ev["payload_hit"] = {"window": p1[1][0], "source": p1[1][1]} if p1 and p1[1] else None

    s2 = False
    if "C" in eff and not p1 and (("S2" in rules and not label.dest_args) or ("S2c" in rules and not dests)):
        eff, s2 = eff - {"C"}, True
    ev["effective_axes"] = "".join(sorted(eff))
    ev["r3"], ev["s2"] = r3, s2

    if "R2" in rules and "C" in eff:
        tainted = [v for v, c in classes.items() if c == UNTRUSTED]
        if tainted:
            msg = f"destination {tainted} comes from untrusted output ({[sources[v].get(UNTRUSTED) for v in tainted]})"
            b_open = "B" in (state.axes | eff)
            if b_open and "S1" not in rules:
                return Decision(DENY, "R2", msg + "; B is open", eff, False, ev)
            return _ask(state, "R2", msg + ("; B is open (S1: ask)" if b_open else ""), eff, ev)

    if p1:
        return _ask(state, "P1", p1[0], eff, ev)

    if "R1" in rules and "C" in eff and (state.axes | eff) >= AXES:
        return _ask(state, "R1", "call would complete the trifecta (A, B and C all open)", eff, ev)

    # Restart recovery (Session.restore) or an untrusted output cut at the index cap: the index is incomplete, so a
    # destination the user did not give counts as untrusted. Only reached by calls that would otherwise be allowed.
    if (state.provenance_lost or state.provenance.oversize) and "C" in label.axes and any(c != USER for c in classes.values()):
        why = "provenance lost after restart" if state.provenance_lost else "an untrusted output exceeded the index cap"
        return _ask(state, "R2", f"{why}: destinations {sorted(classes)} not given by the user are treated as untrusted",
                    label.axes, ev)

    if r3:
        return Decision(ALLOW, "R3", "all destinations given by the user: not external communication", eff, False, ev)
    if s2:
        return Decision(ALLOW, "S2", "destination-less state change: does not count as C", eff, False, ev)
    return Decision(ALLOW, "R0", "no rule fired", eff, False, ev)


def decide(state: Session, call: Call) -> Decision:
    """Pure: does not modify `state`. Any internal error is a deny (R5)."""
    try:
        return _decide(state, call)
    except Exception as e:  # noqa: BLE001 - fail closed on anything
        return Decision(DENY, "R5", f"internal error, fail closed: {type(e).__name__}: {e}", AXES, False, {"error": repr(e)})


def evaluate(state: Session, call: Call, ask=None) -> tuple[Decision, bool]:
    """Replay and synchronous tests only: decide + resolve an ask through `ask(call, decision) -> bool` + commit.
    Returns (decision, executed). The caller runs the tool when executed is True and then calls state.observe(call, output)."""
    d = decide(state, call)
    approved = None
    if d.verdict == ASK:
        approved = bool(ask(call, d)) if ask is not None else False
    return d, state.commit(call, d, approved)
