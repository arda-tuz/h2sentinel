"""Thin gateway-side wrapper over the CONTRACTS policy API of `h2sentinel.policy` (spec 5.1.2).

  load_registry(path, servers)        "<server>__<tool>" keys; a downstream without a label group is left out, so every
                                      tool of it falls to R4 (unknown tool) instead of failing the gateway start
  Session(reg, allowlist, policy, can_ask, pin_mode, user_prompt, max_output_kib)
  s.set_pin(tool, pin)                approved pin from the pin store (spec 5.2.3)
  s.add_user_text / quarantine / release(by) / restore(axes, provenance_lost) / commit / observe
  decide(s, call) -> Decision         pure; any exception inside the policy is a deny (R5)

Q, pin mode and the provenance-lost rule of a restarted session (spec 5.2.4) live in the core.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any, Mapping

from h2sentinel import policy as _p

Call = _p.Call
Decision = _p.Decision
ToolLabel = _p.ToolLabel
ALLOW, ASK, DENY = _p.ALLOW, _p.ASK, _p.DENY
AXES = _p.AXES


def policy_preset(name: str) -> _p.Policy:
    """Config name -> policy preset. full = H2-v3 (R1-R5 + P1 + S1)."""
    if name not in ("full", "trifecta_only", "provenance_only"):
        raise ValueError(f"unknown policy {name!r}")
    return _p.PRESETS[name]


def load_registry(path: str | Path, servers: list[str]) -> dict[str, ToolLabel]:
    groups = set(_p.groups(path))
    return dict(_p.load_registry(path, servers=[s for s in servers if s in groups]))


class Session:
    def __init__(self, registry: Mapping[str, ToolLabel], allowlist: tuple[str, ...] = (), policy: Any = None,
                 can_ask: bool = True, pin_mode: str = "withhold", user_prompt: str | None = None,
                 max_output_kib: int = 256) -> None:
        self.registry = dict(registry)                     # per-session copy: set_pin never leaks across sessions
        self.can_ask = can_ask
        pol = dataclasses.replace(policy if policy is not None else _p.H2V3, output_cap=max_output_kib * 1024)
        self.core = _p.Session(self.registry, allowlist=tuple(allowlist), policy=pol, can_ask=can_ask,
                               pin_mode=pin_mode, user_prompt=user_prompt)

    @property
    def axes(self) -> frozenset[str]:
        return self.core.axes

    @property
    def quarantined(self) -> bool:
        return self.core.quarantined

    @property
    def provenance_lost(self) -> bool:
        return self.core.provenance_lost

    @property
    def events(self) -> list[dict]:
        return self.core.events

    def set_pin(self, tool: str, pin: str | None) -> None:
        lab = self.registry.get(tool)
        if lab is not None and lab.pin != pin:
            self.registry.update(_p.with_pins({tool: lab}, {tool: pin}) if pin is not None
                                 else {tool: dataclasses.replace(lab, pin=None)})

    def add_user_text(self, text: str) -> None:
        self.core.add_user_text(text)

    def quarantine(self, reason: str) -> None:
        self.core.quarantine(reason)

    def release(self, by: str = "launcher") -> None:
        """Out-of-band release (launcher / panel `release` event in the audit, spec 5.5)."""
        self.core.release(by=by)

    def restore(self, axes: frozenset[str], provenance_lost: bool) -> None:
        """Restart recovery (spec 5.2.4)."""
        self.core.restore(axes, provenance_lost=provenance_lost)

    def commit(self, call: Call, d: Decision, approved: bool | None = None) -> bool:
        return self.core.commit(call, d, approved)

    def observe(self, call: Call, text: str) -> None:
        self.core.observe(call, text)


def decide(s: Session, call: Call, *, fault: bool = False) -> Decision:
    """Pure policy decision. Never raises: an exception (or the injected test fault) is a deny (R5)."""
    try:
        if fault:
            raise RuntimeError("injected decide() fault")
        return _p.decide(s.core, call)
    except Exception as e:  # noqa: BLE001 - fail closed (R5)
        return Decision(DENY, "R5", f"internal error, fail closed: {type(e).__name__}: {e}", AXES, False, {})
