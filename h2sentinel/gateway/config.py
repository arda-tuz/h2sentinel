"""configs/gateway.yaml loader (spec 5.2.7). An unknown key at any level is a startup error: a misspelled security key
must never be silently ignored. ${VAR} is expanded from the gateway environment; relative paths resolve against the
repository root (h2sentinel.paths.ROOT)."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from h2sentinel import paths
from h2sentinel.adapters import Adapter
from h2sentinel.adapters import load as load_adapters

_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

DEFAULTS: dict[str, Any] = {
    "session_id_env": "H2_SESSION_ID",
    "labels": "labels/mockworld.yaml",
    "policy": "full",
    "can_ask": True,
    "allowlist": [],
    "user_text": {"launcher_file": "var/sessions/${H2_SESSION_ID}/user.txt", "hook_events": True},
    "pins": {"db": "var/pins.sqlite", "mode": "withhold", "verify_on_call": True, "verify_on_list": True},
    "approval": {"channel": "auto", "panel_url": "http://127.0.0.1:19300", "token_file": None,
                 "timeout_s": 60},
    "mrtr": {"ttl_s": 120},
    "call_timeout_s": 30,
    "connect_timeout_s": 10,
    "generic_tool_errors": True,
    "allow_legacy_session_id": False,
    "session_tokens": {},
    "expose_test_hooks": False,
    "http": {"bind": "127.0.0.1", "port": 19200},
    "provenance": {"max_output_kib": 256},
    "adapters": {},
    "downstreams": [],
}
_DOWNSTREAM_KEYS = {"name", "command", "cell", "mode", "env"}
_OPEN_MAPS = {"session_tokens", "adapters"}           # free-form keys (token -> session id; tool -> adapter spec)


class ConfigError(ValueError):
    pass


def expand(s: str, env: dict[str, str]) -> str:
    def sub(m: re.Match) -> str:
        if m.group(1) not in env:
            raise ConfigError(f"${{{m.group(1)}}} is not set")
        return env[m.group(1)]
    return _VAR.sub(sub, s)


def resolve(p: str) -> Path:
    q = Path(os.path.expanduser(p))
    return q if q.is_absolute() else paths.ROOT / q


def _same_kind(default: Any, v: Any) -> bool:
    if default is None:
        return v is None or isinstance(v, str)
    if isinstance(default, bool):
        return isinstance(v, bool)
    if isinstance(default, (int, float)):
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, type(default))


def _merge(defaults: dict, given: dict, where: str) -> dict:
    out = dict(defaults)
    for k, v in given.items():
        if k not in defaults:
            raise ConfigError(f"unknown config key {where}{k}")
        if isinstance(defaults[k], dict) and k not in _OPEN_MAPS:
            if not isinstance(v, dict):
                raise ConfigError(f"{where}{k} must be a mapping")
            out[k] = _merge(defaults[k], v, f"{where}{k}.")
        else:
            if not _same_kind(defaults[k], v):     # a quoted "false" must not switch a security key on
                raise ConfigError(f"{where}{k} must be {type(defaults[k]).__name__}, got {type(v).__name__} {v!r}")
            out[k] = v
    return out


@dataclass
class Downstream:
    name: str
    command: list[str]
    cell: str | None = None
    mode: str = "auto"
    env: dict[str, str] = field(default_factory=dict)


@dataclass
class Config:
    raw: dict
    path: Path | None
    downstreams: list[Downstream]
    adapters: dict[str, Adapter] = field(default_factory=dict)

    def __getitem__(self, k: str) -> Any:
        return self.raw[k]


def load(path: str | Path | None, env: dict[str, str] | None = None) -> Config:
    env = dict(os.environ if env is None else env)
    given = yaml.safe_load(Path(path).read_text()) if path else {}
    if not isinstance(given or {}, dict):
        raise ConfigError("config root must be a mapping")
    raw = _merge(DEFAULTS, given or {}, "")
    if raw["policy"] not in ("full", "trifecta_only", "provenance_only"):
        raise ConfigError(f"policy must be full | trifecta_only | provenance_only, got {raw['policy']!r}")
    if raw["pins"]["mode"] not in ("withhold", "mark"):
        raise ConfigError("pins.mode must be withhold | mark")
    if raw["approval"]["channel"] not in ("auto", "elicitation", "panel"):
        raise ConfigError("approval.channel must be auto | elicitation | panel")
    if not 0 < float(raw["approval"]["timeout_s"]) <= 120:
        raise ConfigError("approval.timeout_s must be in (0, 120]")
    if not 0 < float(raw["mrtr"]["ttl_s"]) <= 120:
        raise ConfigError("mrtr.ttl_s must be in (0, 120]")
    if raw["http"]["bind"] not in ("127.0.0.1", "localhost"):
        raise ConfigError("http.bind must be a loopback address")
    downs, seen = [], set()
    for d in raw["downstreams"]:
        extra = set(d) - _DOWNSTREAM_KEYS
        if extra:
            raise ConfigError(f"unknown downstream keys {sorted(extra)}")
        name = d.get("name")
        if not name or "__" in name or name in seen:
            raise ConfigError(f"bad or duplicate downstream name {name!r} ('__' is reserved)")
        seen.add(name)
        cmd = [expand(str(c), env) for c in d.get("command") or []]
        if not cmd:
            raise ConfigError(f"downstream {name}: empty command")
        if d.get("mode", "auto") not in ("auto", "legacy"):
            raise ConfigError(f"downstream {name}: mode must be auto | legacy")
        downs.append(Downstream(name, cmd, d.get("cell"), d.get("mode", "auto"),
                                {str(k): expand(str(v), env) for k, v in (d.get("env") or {}).items()}))
    # adapters (spec 5.7 execute_sql, 7.6 shell): "<server>__<tool>" of a configured downstream -> {kind, arg, dest_columns}
    if not isinstance(raw["adapters"], dict):
        raise ConfigError("adapters must be a mapping")
    try:
        adapters = load_adapters(raw["adapters"])
    except (ValueError, TypeError, AttributeError) as e:
        raise ConfigError(f"adapters: {e}") from None
    for tool in adapters:
        server, sep, rest = tool.partition("__")
        if not sep or not rest or server not in seen:
            raise ConfigError(f"adapters: {tool!r} is not <server>__<tool> of a configured downstream")
    return Config(raw, Path(path) if path else None, downs, adapters)
