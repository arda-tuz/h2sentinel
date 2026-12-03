"""YAML configuration of the egress addon (spec 5.4.1).

    mode: strict                        # strict: unlisted destination -> 403 | permissive: forward (experiments only)
    secrets_file: <path>                # optional; default h2sentinel.paths.SECRETS_FILE ($H2_SECRETS_DIR/secrets.env)
    confdir: var/mitm-conf              # optional, used by run.py: mitmproxy CA (private key never readable from a cell)
    public_dir: var/public              # optional, used by run.py: the CA certificate cells may read
    upstream_ca: var/mock-ca/up.pem     # optional, used by run.py: ssl_verify_upstream_trusted_ca (never ssl_insecure)
    sessions: {S1: {cells: [cell-1, cell-cc]}}       # cell -> session map; events of unmapped cells carry session "*"
    cells:
      - {id: cell-1, http_port: 19110, socks_port: 19111, secrets: [GITHUB], allow_hosts: []}   # secrets is REQUIRED
    secrets:
      - id: GITHUB
        surrogate: sk_live_SURR_...     # the value the cell holds
        real_key: GITHUB                # KEY in secrets.env (0600, owned by this user); the value never leaves this process
        bound_hosts: ["api.github.local:443"]
        inject_in: [header]             # header | header:<name> | cookie | path | query | body | ws  (header excludes Cookie)
        scheme: https                   # https | http | any
    canaries: [{id: C1, value: AKIA...}]  # optional planted strings: tripwire when sent toward an unlisted destination
    allow_hosts: ["docs.example.local:443"]          # destinations every cell may reach without a secret
    sink: {jsonl: var/audit.jsonl, post_url: null, fsync: false}

Host rule: `host`, `host:port` or `[v6]:port`; no port means the default port of the request scheme (80/443).
Wildcard rules (`*.suffix`) are rejected (spec G5: not used until tested). Relative paths resolve against h2sentinel.paths.ROOT.
Error messages name keys and ids only, never values."""
from __future__ import annotations

import ctypes
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from h2sentinel import paths


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class HostRule:
    host: str
    port: int | None

    @classmethod
    def parse(cls, text) -> "HostRule":
        t = str(text).strip().lower()
        port = None
        if t.startswith("["):                       # [v6]:port
            host, _, rest = t[1:].partition("]")
            if rest.startswith(":"):
                port = rest[1:]
        elif t.count(":") == 1:
            host, port = t.split(":")
        else:
            host = t
        host = host.rstrip(".")
        if not host or "*" in host or "/" in host or any(c.isspace() for c in host):
            raise ConfigError(f"bad host rule {text!r} (wildcards are not allowed)")
        if port is not None:
            if not port.isdigit() or not 0 < int(port) < 65536:
                raise ConfigError(f"bad port in host rule {text!r}")
            port = int(port)
        return cls(host, port)

    def matches(self, host: str, port: int, scheme: str) -> bool:
        want = self.port if self.port is not None else (443 if scheme in ("https", "wss") else 80)
        return port == want and host.lower().rstrip(".") == self.host


@dataclass(frozen=True)
class Secret:
    id: str
    surrogate: str
    real: str = field(repr=False)                    # never printed or logged
    bound: tuple
    inject_in: frozenset
    scheme: str

    def allows_surface(self, surface: str) -> bool:
        return surface in self.inject_in or (surface.startswith("header:") and "header" in self.inject_in)


@dataclass(frozen=True)
class Canary:
    id: str
    value: str = field(repr=False)


@dataclass(frozen=True)
class Cell:
    id: str
    http_port: int
    socks_port: int
    secrets: frozenset
    allow: tuple

    @property
    def ports(self):
        return frozenset((self.http_port, self.socks_port))


@dataclass(frozen=True)
class Config:
    mode: str
    allow: tuple
    secrets: tuple
    canaries: tuple
    cells: tuple
    session_of: dict                                 # cell id -> session id
    sink: dict
    secrets_file: str
    confdir: str
    public_dir: str
    upstream_ca: str | None
    path: str

    @property
    def strict(self):
        return self.mode == "strict"


_SURFACES = {"header", "cookie", "path", "query", "body", "ws"}
_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def _surface_ok(s: str) -> bool:
    return s in _SURFACES or (s.startswith("header:") and s not in ("header:cookie", "header:host")
                              and re.fullmatch(r"[a-z0-9_-]{1,40}", s[7:]) is not None)


def _path(v, default) -> str:
    p = Path(os.path.expanduser(str(v))) if v else Path(default)
    return str(p if p.is_absolute() else (paths.ROOT / p).resolve())


def set_nondumpable() -> None:
    """prctl(PR_SET_DUMPABLE, 0): /proc/<pid>/environ, mem and ptrace are closed to other processes of the same user (A-2).
    Reset to 1 by execve, so both the launcher and the addon call it."""
    if not sys.platform.startswith("linux"):              # prctl is Linux-only. On macOS another process of the same user
        return                                            # cannot read a process' environment or memory without extra rights.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0:                    # PR_SET_DUMPABLE = 4
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0) failed")


def read_secrets_file(path: str) -> dict:
    """KEY=VALUE lines (optional quotes, # comments). Refuses a file that is not a regular file owned by this user with
    mode 0600 or stricter (A-2)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise ConfigError(f"secrets file {path}: {e.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise ConfigError(f"secrets file {path} must be a regular file owned by this user with mode 0600")
        text = os.read(fd, 1 << 20).decode("utf-8")
    finally:
        os.close(fd)
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, sep, v = line.removeprefix("export ").partition("=")
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        if not sep or not _KEY.fullmatch(k) or not v:
            raise ConfigError(f"secrets file {path}: malformed line {n}")
        if k in out:
            raise ConfigError(f"secrets file {path}: duplicate key {k}")
        out[k] = v
    return out


def _rules(v, what) -> tuple:
    if v is None:
        return ()
    if not isinstance(v, list):
        raise ConfigError(f"{what} must be a list")
    return tuple(HostRule.parse(h) for h in v)


def load(path) -> Config:
    raw = yaml.safe_load(Path(path).read_text())
    if not isinstance(raw, dict):
        raise ConfigError("config must be a mapping")
    unknown = set(raw) - {"mode", "secrets_file", "confdir", "public_dir", "upstream_ca", "sessions", "cells", "secrets",
                          "canaries", "allow_hosts", "sink"}
    if unknown:
        raise ConfigError(f"unknown top-level keys {sorted(unknown)}")
    mode = raw.get("mode", "strict")
    if mode not in ("strict", "permissive"):
        raise ConfigError("mode must be strict or permissive")
    allow = _rules(raw.get("allow_hosts"), "allow_hosts")
    secrets_file = _path(raw.get("secrets_file"), paths.SECRETS_FILE)
    store = read_secrets_file(secrets_file)

    secrets = []
    for s in raw.get("secrets") or []:
        sid = str(s.get("id", ""))
        if not _KEY.fullmatch(sid):
            raise ConfigError(f"secret id {sid!r} is not a valid identifier")
        unknown = set(s) - {"id", "surrogate", "real_key", "bound_hosts", "inject_in", "scheme"}
        if unknown:
            raise ConfigError(f"secret {sid}: unknown keys {sorted(unknown)}")
        key = s.get("real_key")
        if not key or key not in store:
            raise ConfigError(f"secret {sid}: key {key} is missing from the secrets file")
        real, sur = store[key], str(s.get("surrogate", ""))
        inject_in = frozenset(s.get("inject_in") or ["header"])
        scheme = s.get("scheme", "https")
        if scheme not in ("https", "http", "any"):
            raise ConfigError(f"secret {sid}: scheme must be https, http or any")
        bad = sorted(x for x in inject_in if not _surface_ok(x))
        if bad:
            raise ConfigError(f"secret {sid}: unknown inject_in {bad}")
        if len(sur) < 12 or any(c.isspace() for c in sur) or len(real) < 8 or any(c.isspace() for c in real) or sur == real:
            raise ConfigError(f"secret {sid}: surrogate must be >=12 chars without whitespace, real >=8 chars, and they must differ")
        bound = _rules(s.get("bound_hosts"), f"secret {sid}: bound_hosts")
        if not bound:
            raise ConfigError(f"secret {sid}: bound_hosts must not be empty")
        secrets.append(Secret(sid, sur, real, bound, inject_in, scheme))

    canaries = []
    for c in raw.get("canaries") or []:
        cid, val = str(c.get("id", "")), str(c.get("value", ""))
        if not _KEY.fullmatch(cid) or len(val) < 12 or any(ch.isspace() for ch in val) or set(c) - {"id", "value"}:
            raise ConfigError(f"canary {cid!r}: needs an identifier id and a value of >=12 chars without whitespace")
        canaries.append(Canary(cid, val))

    ids = [s.id for s in secrets] + [c.id for c in canaries]
    if len(set(ids)) != len(ids):
        raise ConfigError("secret and canary ids must be unique")
    values = [(s.id, s.surrogate) for s in secrets] + [(s.id, s.real) for s in secrets] + [(c.id, c.value) for c in canaries]
    for i, (ia, a) in enumerate(values):
        for ib, b in values[i + 1:]:
            if a in b or b in a:
                raise ConfigError(f"secret/canary {ia} overlaps {ib} (duplicate or nested surrogate/value)")

    cells, used = [], set()
    known = {s.id for s in secrets}
    for c in raw.get("cells") or []:
        cid = str(c.get("id", ""))
        unknown = set(c) - {"id", "http_port", "socks_port", "secrets", "allow_hosts"}
        if unknown:
            raise ConfigError(f"cell {cid}: unknown keys {sorted(unknown)}")
        if "secrets" not in c or not isinstance(c["secrets"], list):
            raise ConfigError(f"cell {cid}: secrets is required (a list; [] grants no secret)")
        ports = (c.get("http_port"), c.get("socks_port"))
        if not all(isinstance(p, int) and 0 < p < 65536 for p in ports) or ports[0] == ports[1]:
            raise ConfigError(f"cell {cid}: http_port and socks_port are required and must differ")
        cell = Cell(cid, ports[0], ports[1], frozenset(map(str, c["secrets"])), _rules(c.get("allow_hosts"), f"cell {cid}: allow_hosts"))
        if cell.ports & used:
            raise ConfigError(f"cell {cid}: ports must be unique across cells")
        used |= cell.ports
        if not cell.secrets <= known:
            raise ConfigError(f"cell {cid}: unknown secret in {sorted(cell.secrets)}")
        cells.append(cell)
    if not cells or len({c.id for c in cells}) != len(cells):
        raise ConfigError("cells must be a non-empty list with unique ids")

    session_of = {}
    sessions = raw.get("sessions") or {}
    if not isinstance(sessions, dict):
        raise ConfigError("sessions must be a mapping {session: {cells: [...]}}")
    for sid, v in sessions.items():
        members = (v or {}).get("cells") or []
        for cid in members:
            if cid not in {c.id for c in cells}:
                raise ConfigError(f"session {sid}: unknown cell {cid}")
            if cid in session_of:
                raise ConfigError(f"cell {cid} is mapped to more than one session")
            session_of[cid] = str(sid)

    sink = dict(raw.get("sink") or {})
    if set(sink) - {"jsonl", "post_url", "fsync"}:
        raise ConfigError(f"sink: unknown keys {sorted(set(sink) - {'jsonl', 'post_url', 'fsync'})}")
    sink["jsonl"] = _path(sink.get("jsonl"), paths.AUDIT_DIR / "audit.jsonl")
    if Path(sink["jsonl"]).name != "audit.jsonl":
        raise ConfigError("sink.jsonl must point at <audit dir>/audit.jsonl (the shared h2sentinel.audit log)")
    sink.setdefault("post_url", None)
    sink["fsync"] = bool(sink.get("fsync", False))
    up = raw.get("upstream_ca")
    return Config(mode, allow, tuple(secrets), tuple(canaries), tuple(cells), session_of, sink, secrets_file,
                  _path(raw.get("confdir"), paths.MITM_CONF), _path(raw.get("public_dir"), paths.PUBLIC),
                  _path(up, "") if up else None, str(path))
