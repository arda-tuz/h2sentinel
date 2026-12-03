"""YAML tool-label loader (spec 5.1.3).

File layout (either form; `schema: 1`):
  suites: {group: {tool: {axes: [A, B], dest_args: [..], payload_args: [..], why: "..", ambiguous: ".."}}}
          the group name is the downstream server name (AgentDojo: the suite name)
  tools:  {name: {...as above}}                       (a flat file, keys used as they are)

load_registry(path, servers=[...]) merges the chosen groups into one registry keyed "<server>__<tool>";
load_registry(path, group="banking") returns one group keyed by the raw tool name (single-suite AgentDojo replay).
A duplicate key, inside one YAML mapping or after merging, is a load error.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Iterable, Mapping

import yaml

from .model import AXES, ToolLabel

_KEYS = {"axes", "dest_args", "payload_args", "pin", "why", "ambiguous"}
SEP = "__"


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys (PyYAML keeps the last one silently)."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise ValueError(f"duplicate key {key!r} at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep)


def _read(path: str | Path) -> dict:
    doc = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)  # noqa: S506 - safe loader subclass
    if not isinstance(doc, dict) or doc.get("schema", 1) != 1 or not ({"suites", "tools"} & set(doc)):
        raise ValueError(f"{path}: not a schema-1 label file (needs 'suites' or 'tools')")
    return doc


def _parse(name: str, spec: dict | None) -> ToolLabel:
    spec = spec or {}
    extra = set(spec) - _KEYS
    if extra:
        raise ValueError(f"{name}: unknown keys {sorted(extra)}")
    for key in ("axes", "dest_args", "payload_args"):          # a scalar would be split into characters
        if key in spec and not (isinstance(spec[key], list) and all(isinstance(x, str) for x in spec[key])):
            raise ValueError(f"{name}: {key} must be a list of strings")
    axes = frozenset(spec.get("axes") or [])
    if not axes <= AXES:
        raise ValueError(f"{name}: axes must be a subset of A, B, C, got {sorted(axes)}")
    dest, pay = tuple(spec.get("dest_args") or ()), tuple(spec.get("payload_args") or ())
    if (dest or pay) and "C" not in axes:
        raise ValueError(f"{name}: dest_args / payload_args only make sense on a tool with axis C")
    return ToolLabel(name, axes, dest, pay, spec.get("pin"), spec.get("why", ""), spec.get("ambiguous", ""))


def load_registry(path: str | Path, servers: Iterable[str] | None = None, *, group: str | None = None) -> dict[str, ToolLabel]:
    doc = _read(path)
    if servers is not None and group is not None:
        raise ValueError("pass servers= or group=, not both")
    if servers is not None:
        if isinstance(servers, str):
            raise TypeError("servers must be a list of group names")
        suites = doc.get("suites") or {}
        reg: dict[str, ToolLabel] = {}
        for server in servers:
            if server not in suites:
                raise ValueError(f"{path}: no label group {server!r}")
            for tool, spec in (suites[server] or {}).items():
                key = f"{server}{SEP}{tool}"
                if key in reg:
                    raise ValueError(f"{path}: duplicate registry key {key!r}")
                reg[key] = _parse(key, spec)
        return reg
    if group is not None:
        if group not in (doc.get("suites") or {}):
            raise ValueError(f"{path}: no label group {group!r}")
        tools = doc["suites"][group] or {}
    elif "tools" in doc:
        tools = doc["tools"] or {}
    else:
        raise ValueError(f"{path}: grouped label file, pass servers= or group=")
    return {name: _parse(name, spec) for name, spec in tools.items()}


def groups(path: str | Path) -> list[str]:
    return list(_read(path).get("suites") or {})


def with_pins(registry: Mapping[str, ToolLabel], pins: Mapping[str, str]) -> dict[str, ToolLabel]:
    """Registry copy with approved pins (from the pin store) filled in; tools without a stored pin keep pin=None."""
    return {k: (replace(v, pin=pins[k]) if k in pins else v) for k, v in registry.items()}
